"""Declarative lakehouse schema and sensitivity catalog.

Maps relational tables, columns, entity keys, and row-level sensitivity predicates
to initial SecurityLabels for SQL AST lineage propagation.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from dataflow_guard.lattice import Confidentiality, Integrity, SecurityLabel


class ColumnPolicy(BaseModel):
    """Sensitivity and provenance metadata for a single table column."""

    model_config = ConfigDict(frozen=True)

    name: str
    confidentiality: Confidentiality | None = None
    integrity: Integrity | None = None
    pii_tags: frozenset[str] = Field(default_factory=frozenset)
    entity_key: bool = False

    @field_validator("confidentiality", mode="before")
    @classmethod
    def _parse_conf(cls, value: Any) -> Confidentiality | None:
        if value is None:
            return None
        return Confidentiality.from_str(value)

    @field_validator("integrity", mode="before")
    @classmethod
    def _parse_integ(cls, value: Any) -> Integrity | None:
        if value is None:
            return None
        return Integrity.from_str(value)

    @field_validator("pii_tags", mode="before")
    @classmethod
    def _parse_tags(cls, value: Any) -> frozenset[str]:
        if value is None:
            return frozenset()
        return frozenset(str(t).strip().lower() for t in value if str(t).strip())


class RowPolicy(BaseModel):
    """Row-level sensitivity rule triggered when matching rows are read."""

    model_config = ConfigDict(frozen=True)

    name: str
    predicate: str
    confidentiality: Confidentiality | None = None
    integrity: Integrity | None = None
    add_pii_tags: frozenset[str] = Field(default_factory=frozenset)

    @field_validator("confidentiality", mode="before")
    @classmethod
    def _parse_conf(cls, value: Any) -> Confidentiality | None:
        if value is None:
            return None
        return Confidentiality.from_str(value)

    @field_validator("integrity", mode="before")
    @classmethod
    def _parse_integ(cls, value: Any) -> Integrity | None:
        if value is None:
            return None
        return Integrity.from_str(value)

    @field_validator("add_pii_tags", mode="before")
    @classmethod
    def _parse_tags(cls, value: Any) -> frozenset[str]:
        if value is None:
            return frozenset()
        return frozenset(str(t).strip().lower() for t in value if str(t).strip())


class TablePolicy(BaseModel):
    """Table-level default security labels, column policies, and row policies."""

    model_config = ConfigDict(frozen=True)

    name: str
    default_confidentiality: Confidentiality = Confidentiality.INTERNAL
    default_integrity: Integrity = Integrity.VERIFIED
    columns: dict[str, ColumnPolicy] = Field(default_factory=dict)
    row_policies: tuple[RowPolicy, ...] = Field(default_factory=tuple)

    @field_validator("default_confidentiality", mode="before")
    @classmethod
    def _parse_conf(cls, value: Any) -> Confidentiality:
        return Confidentiality.from_str(value)

    @field_validator("default_integrity", mode="before")
    @classmethod
    def _parse_integ(cls, value: Any) -> Integrity:
        return Integrity.from_str(value)

    def column_names(self) -> list[str]:
        """Return declared column names in schema order."""
        return [col.name for col in self.columns.values()]

    def entity_key_columns(self) -> list[str]:
        """Return column names marked as entity keys for k-anonymity counting."""
        return [col.name for col in self.columns.values() if col.entity_key]

    def column_label(
        self,
        column_name: str,
        row_predicates: Iterable[str] = (),
    ) -> SecurityLabel:
        """Resolve the SecurityLabel for a column (falling back to table defaults)."""
        key = column_name.lower()
        col_policy = self.columns.get(key)
        canonical_table = self.name.lower()
        canonical_col = col_policy.name.lower() if col_policy else key

        if col_policy is None:
            conf = self.default_confidentiality
            integ = self.default_integrity
            pii_tags: frozenset[str] = frozenset()
        else:
            conf = (
                col_policy.confidentiality
                if col_policy.confidentiality is not None
                else self.default_confidentiality
            )
            integ = (
                col_policy.integrity
                if col_policy.integrity is not None
                else self.default_integrity
            )
            pii_tags = col_policy.pii_tags

        return SecurityLabel(
            confidentiality=conf,
            integrity=integ,
            pii_tags=pii_tags,
            source_tables=frozenset({canonical_table}),
            source_columns=frozenset({f"{canonical_table}.{canonical_col}"}),
            row_predicates=frozenset(row_predicates),
        )


class SchemaCatalog:
    """In-memory catalog of table/column/row security policies."""

    def __init__(
        self,
        tables: Mapping[str, TablePolicy],
        unknown_default_confidentiality: Confidentiality = Confidentiality.INTERNAL,
        unknown_default_integrity: Integrity = Integrity.UNTRUSTED,
    ) -> None:
        self._tables: dict[str, TablePolicy] = {k.lower(): v for k, v in tables.items()}
        self.unknown_default_confidentiality = unknown_default_confidentiality
        self.unknown_default_integrity = unknown_default_integrity

    @property
    def tables(self) -> Mapping[str, TablePolicy]:
        return self._tables

    def get_table(self, table_name: str) -> TablePolicy | None:
        """Look up a table by bare name or schema-qualified name."""
        key = table_name.lower()
        if key in self._tables:
            return self._tables[key]
        if "." in key:
            bare = key.split(".")[-1]
            return self._tables.get(bare)
        return None

    def unknown_column_label(self, table_name: str, column_name: str) -> SecurityLabel:
        """Conservative label for columns from tables not registered in the catalog."""
        t = table_name.lower()
        c = column_name.lower()
        return SecurityLabel(
            confidentiality=self.unknown_default_confidentiality,
            integrity=self.unknown_default_integrity,
            source_tables=frozenset({t}) if t else frozenset(),
            source_columns=frozenset({f"{t}.{c}" if t else c}),
        )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> SchemaCatalog:
        """Construct a SchemaCatalog from a parsed YAML/JSON dictionary."""
        unknown_cfg = data.get("unknown_table_default", {}) or {}
        unknown_conf = Confidentiality.from_str(unknown_cfg.get("confidentiality", "INTERNAL"))
        unknown_integ = Integrity.from_str(unknown_cfg.get("integrity", "UNTRUSTED"))

        tables_raw = data.get("tables", {}) or {}
        tables: dict[str, TablePolicy] = {}

        for table_name, t_cfg in tables_raw.items():
            t_cfg = t_cfg or {}
            cols_raw = t_cfg.get("columns", {}) or {}
            columns: dict[str, ColumnPolicy] = {}
            for col_name, c_cfg in cols_raw.items():
                c_cfg = c_cfg or {}
                columns[col_name.lower()] = ColumnPolicy(
                    name=col_name.lower(),
                    confidentiality=c_cfg.get("confidentiality"),
                    integrity=c_cfg.get("integrity"),
                    pii_tags=c_cfg.get("pii_tags", ()),
                    entity_key=bool(c_cfg.get("entity_key", False)),
                )

            row_policies_raw = t_cfg.get("row_policies", ()) or ()
            row_policies = tuple(
                RowPolicy(
                    name=rp["name"],
                    predicate=rp["predicate"],
                    confidentiality=rp.get("confidentiality"),
                    integrity=rp.get("integrity"),
                    add_pii_tags=rp.get("add_pii_tags", ()),
                )
                for rp in row_policies_raw
            )

            tables[table_name.lower()] = TablePolicy(
                name=table_name.lower(),
                default_confidentiality=t_cfg.get("default_confidentiality", "INTERNAL"),
                default_integrity=t_cfg.get("default_integrity", "VERIFIED"),
                columns=columns,
                row_policies=row_policies,
            )

        return cls(
            tables=tables,
            unknown_default_confidentiality=unknown_conf,
            unknown_default_integrity=unknown_integ,
        )

    @classmethod
    def from_yaml(cls, path: str | Path) -> SchemaCatalog:
        """Load a SchemaCatalog from a YAML file."""
        content = Path(path).read_text(encoding="utf-8")
        data = yaml.safe_load(content) or {}
        return cls.from_dict(data)
