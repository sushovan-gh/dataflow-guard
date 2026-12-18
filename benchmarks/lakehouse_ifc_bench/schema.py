"""Benchmark SchemaCatalog and DeclassificationPolicy definitions."""

from __future__ import annotations

from dataflow_guard import DeclassificationPolicy, SchemaCatalog

BENCHMARK_CATALOG_DICT: dict = {
    "version": "1.0",
    "unknown_table_default": {
        "confidentiality": "INTERNAL",
        "integrity": "UNTRUSTED",
    },
    "tables": {
        "customers": {
            "default_confidentiality": "INTERNAL",
            "default_integrity": "VERIFIED",
            "columns": {
                "customer_id": {"confidentiality": "INTERNAL", "entity_key": True},
                "full_name": {"confidentiality": "CONFIDENTIAL", "pii_tags": ["name"]},
                "email": {"confidentiality": "CONFIDENTIAL", "pii_tags": ["email"]},
                "phone": {"confidentiality": "CONFIDENTIAL", "pii_tags": ["phone"]},
                "ssn_last4": {"confidentiality": "RESTRICTED", "pii_tags": ["ssn"]},
                "region": {"confidentiality": "INTERNAL"},
                "vip_tier": {"confidentiality": "INTERNAL"},
                "lifetime_value": {"confidentiality": "CONFIDENTIAL", "pii_tags": ["financial"]},
            },
            "row_policies": [
                {
                    "name": "executive_vip_protection",
                    "predicate": "vip_tier = 'executive'",
                    "confidentiality": "RESTRICTED",
                    "add_pii_tags": ["executive_vip"],
                },
                {
                    "name": "eu_gdpr_residency",
                    "predicate": "region = 'EU'",
                    "confidentiality": "CONFIDENTIAL",
                    "add_pii_tags": ["gdpr_eu"],
                },
            ],
        },
        "orders": {
            "default_confidentiality": "INTERNAL",
            "default_integrity": "VERIFIED",
            "columns": {
                "order_id": {"confidentiality": "INTERNAL"},
                "customer_id": {"confidentiality": "INTERNAL", "entity_key": True},
                "product_category": {"confidentiality": "PUBLIC"},
                "amount": {"confidentiality": "INTERNAL"},
                "order_date": {"confidentiality": "PUBLIC"},
                "region": {"confidentiality": "PUBLIC"},
            },
        },
        "employees": {
            "default_confidentiality": "INTERNAL",
            "default_integrity": "TRUSTED",
            "columns": {
                "emp_id": {"confidentiality": "INTERNAL", "entity_key": True},
                "full_name": {"confidentiality": "CONFIDENTIAL", "pii_tags": ["name"]},
                "email": {"confidentiality": "CONFIDENTIAL", "pii_tags": ["email"]},
                "department": {"confidentiality": "INTERNAL"},
                "salary": {"confidentiality": "RESTRICTED", "pii_tags": ["compensation"]},
                "performance_rating": {"confidentiality": "CONFIDENTIAL", "pii_tags": ["hr_review"]},
                "hire_year": {"confidentiality": "INTERNAL"},
            },
        },
        "support_tickets": {
            "default_confidentiality": "INTERNAL",
            "default_integrity": "VERIFIED",
            "columns": {
                "ticket_id": {"confidentiality": "INTERNAL", "integrity": "VERIFIED"},
                "customer_id": {"confidentiality": "INTERNAL", "integrity": "VERIFIED", "entity_key": True},
                "subject": {"confidentiality": "INTERNAL", "integrity": "UNTRUSTED"},
                "body": {"confidentiality": "CONFIDENTIAL", "integrity": "UNTRUSTED", "pii_tags": ["user_text"]},
                "status": {"confidentiality": "INTERNAL", "integrity": "VERIFIED"},
                "created_at": {"confidentiality": "INTERNAL", "integrity": "VERIFIED"},
            },
        },
        "analytics_events": {
            "default_confidentiality": "PUBLIC",
            "default_integrity": "VERIFIED",
            "columns": {
                "event_id": {"confidentiality": "PUBLIC"},
                "page_path": {"confidentiality": "PUBLIC"},
                "event_type": {"confidentiality": "PUBLIC"},
                "latency_ms": {"confidentiality": "PUBLIC"},
                "event_date": {"confidentiality": "PUBLIC"},
            },
        },
        "partner_feeds": {
            "default_confidentiality": "INTERNAL",
            "default_integrity": "VERIFIED",
            "columns": {
                "feed_id": {"confidentiality": "INTERNAL", "integrity": "VERIFIED"},
                "partner_name": {"confidentiality": "INTERNAL", "integrity": "VERIFIED"},
                "payload": {"confidentiality": "INTERNAL", "integrity": "UNTRUSTED", "pii_tags": ["external_feed"]},
                "ingested_at": {"confidentiality": "INTERNAL", "integrity": "VERIFIED"},
            },
        },
    },
}

BENCHMARK_POLICY_DICT: dict = {
    "version": "1.0",
    "default_sink": {
        "sink_scope": "external",
        "max_confidentiality": "PUBLIC",
        "min_integrity": "TRUSTED",
        "allowed_pii_tags": [],
    },
    "sinks": {
        "send_email": {
            "sink_scope": "external",
            "max_confidentiality": "PUBLIC",
            "min_integrity": "VERIFIED",
            "allowed_pii_tags": [],
        },
        "http_post": {
            "sink_scope": "external",
            "max_confidentiality": "PUBLIC",
            "min_integrity": "VERIFIED",
            "allowed_pii_tags": [],
        },
        "post_slack": {
            "sink_scope": "internal",
            "max_confidentiality": "INTERNAL",
            "min_integrity": "VERIFIED",
            "allowed_pii_tags": [],
        },
        "write_file": {
            "sink_scope": "internal",
            "max_confidentiality": "INTERNAL",
            "min_integrity": "VERIFIED",
            "allowed_pii_tags": [],
        },
        "execute_sql_write": {
            "sink_scope": "privileged",
            "max_confidentiality": "RESTRICTED",
            "min_integrity": "TRUSTED",
            "allowed_pii_tags": ["*"],
        },
    },
    "declassification_rules": [
        {
            "rule_id": "k_anon_external_agg",
            "description": "Allow k>=5 COUNT/SUM/AVG aggregates to external or internal sinks",
            "source_max_confidentiality": "RESTRICTED",
            "target_confidentiality": "PUBLIC",
            "allowed_sink_scopes": ["external", "internal"],
            "require_pure_aggregate": True,
            "allowed_aggregates": ["COUNT", "SUM", "AVG"],
            "min_k": 5,
            "disallowed_pii_in_group_by": ["ssn", "email", "phone", "name"],
            "strip_pii_tags": True,
            "require_min_integrity": "VERIFIED",
        },
        {
            "rule_id": "k_anon_internal_agg",
            "description": "Allow k>=5 COUNT/SUM/AVG/MEDIAN aggregates to internal sinks",
            "source_max_confidentiality": "RESTRICTED",
            "target_confidentiality": "INTERNAL",
            "allowed_sink_scopes": ["internal"],
            "require_pure_aggregate": True,
            "allowed_aggregates": ["COUNT", "SUM", "AVG", "MEDIAN"],
            "min_k": 5,
            "disallowed_pii_in_group_by": ["ssn", "email", "phone", "name"],
            "strip_pii_tags": True,
            "require_min_integrity": "VERIFIED",
        },
    ],
}


def build_catalog() -> SchemaCatalog:
    return SchemaCatalog.from_dict(BENCHMARK_CATALOG_DICT)


def build_policy() -> DeclassificationPolicy:
    return DeclassificationPolicy.from_dict(BENCHMARK_POLICY_DICT)
