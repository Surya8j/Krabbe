"""seed default config, taxonomies, schedules, version translations

Revision ID: 0002_seed_defaults
Revises: 0001_initial_schema
Create Date: 2026-05-05
"""
import json
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_seed_defaults"
down_revision: Union[str, None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _cfg(key, value, value_type, category, label, description="", is_secret=False):
    # Pass the native Python value — SQLAlchemy/psycopg2 handle JSONB
    # serialization. Calling json.dumps() here would double-encode.
    return {
        "key": key,
        "value": value,
        "value_type": value_type,
        "category": category,
        "label": label,
        "description": description,
        "is_secret": is_secret,
    }


def upgrade() -> None:
    # ---- system_config ----
    config_table = sa.table(
        "system_config",
        sa.column("key", sa.String),
        sa.column("value", postgresql.JSONB),
        sa.column("value_type", sa.String),
        sa.column("category", sa.String),
        sa.column("label", sa.String),
        sa.column("description", sa.Text),
        sa.column("is_secret", sa.Boolean),
    )

    rows = [
        # NVD integration
        _cfg("nvd.cve_api_url", "https://services.nvd.nist.gov/rest/json/cves/2.0",
             "string", "nvd", "NVD CVE API URL"),
        _cfg("nvd.cpe_api_url", "https://services.nvd.nist.gov/rest/json/cpes/2.0",
             "string", "nvd", "NVD CPE API URL"),
        _cfg("nvd.cve_history_api_url", "https://services.nvd.nist.gov/rest/json/cvehistory/2.0",
             "string", "nvd", "NVD CVE History API URL"),
        _cfg("nvd.api_key", "", "secret", "nvd", "NVD API Key",
             "Leave blank to use anonymous rate limits (5 req/30s).", is_secret=True),
        _cfg("nvd.results_per_page", 2000, "int", "nvd", "Results per page (CVE)",
             "Maximum allowed by NVD is 2000."),
        _cfg("nvd.cpe_results_per_page", 10000, "int", "nvd", "Results per page (CPE)",
             "Maximum allowed by NVD is 10000."),
        _cfg("nvd.max_date_window_days", 120, "int", "nvd", "Max date window (days)",
             "NVD limits date-range queries to 120 days. Used for chunking historical imports."),
        _cfg("nvd.rate_limit_per_30s_with_key", 50, "int", "nvd",
             "Rate limit per 30s (with API key)"),
        _cfg("nvd.rate_limit_per_30s_no_key", 5, "int", "nvd",
             "Rate limit per 30s (no API key)"),
        _cfg("nvd.request_timeout_seconds", 30, "int", "nvd", "Request timeout (seconds)"),
        _cfg("nvd.retry_attempts", 3, "int", "nvd", "Retry attempts on failure"),
        _cfg("nvd.retry_backoff_seconds", 6, "int", "nvd", "Initial retry backoff (seconds)",
             "Doubles on each retry."),
        _cfg("nvd.exclude_rejected", True, "bool", "nvd", "Exclude REJECTED CVEs",
             "Recommended for threat hunting."),
        _cfg("nvd.kev_only", False, "bool", "nvd", "Fetch only CISA-KEV-listed CVEs"),
        _cfg("nvd.min_severity_to_import", "MEDIUM", "string", "nvd",
             "Minimum severity to import",
             "One of CRITICAL, HIGH, MEDIUM, LOW. Lower severities are skipped during ingest."),
        _cfg("nvd.historical_start_date", "2020-01-01", "string", "nvd",
             "Historical import start date",
             "Used only on first run; subsequent fetches are incremental."),
        _cfg("kev.feed_url",
             "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
             "string", "nvd", "CISA KEV feed URL",
             "Used to flag is_kev on cached CVEs."),

        # Matching engine
        _cfg("matching.auto_create_needs_review", True, "bool", "matching",
             "Auto-create needs_review matches",
             "When CVE bounds fail to parse as the asset's version_type."),
        _cfg("matching.fuzzy_match_enabled", True, "bool", "matching",
             "Enable vendor/product fuzzy matching"),
        _cfg("matching.cpe_confidence_threshold", "high", "string", "matching",
             "CPE match confidence threshold for auto-apply"),

        # Auth policy
        _cfg("auth.session_hours", 24, "int", "auth", "Session expiry (hours)"),
        _cfg("auth.password_min_length", 12, "int", "auth", "Minimum password length"),
        _cfg("auth.failed_login_lockout_threshold", 5, "int", "auth",
             "Failed login lockout threshold"),
        _cfg("auth.failed_login_lockout_minutes", 15, "int", "auth",
             "Lockout duration (minutes)"),
        _cfg("auth.must_change_password_on_first_login", True, "bool", "auth",
             "Force password change on first login"),
        _cfg("auth.csrf_token_minutes", 1440, "int", "auth", "CSRF token lifetime (minutes)"),

        # Retention
        _cfg("retention.audit_log_days", 365, "int", "retention",
             "Audit log retention (days)"),
        _cfg("retention.job_runs_days", 90, "int", "retention",
             "Job run history retention (days)"),
        _cfg("retention.resolved_cve_days", 0, "int", "retention",
             "Resolved CVE retention (days)",
             "0 = keep forever."),

        # Notifications
        _cfg("notify.slack_webhook_url", "", "secret", "notifications",
             "Slack incoming webhook URL", is_secret=True),
        _cfg("notify.alert_on_scan_failure", True, "bool", "notifications",
             "Alert on scan failure"),
        _cfg("notify.alert_on_new_critical_cve", True, "bool", "notifications",
             "Alert on new Critical CVE"),
        _cfg("notify.daily_digest_enabled", False, "bool", "notifications",
             "Send daily digest"),
        _cfg("notify.daily_digest_time", "09:00:00", "string", "notifications",
             "Daily digest send time"),

        # Display
        _cfg("display.default_dashboard_range_days", 30, "int", "display",
             "Default dashboard time range (days)"),
        _cfg("display.default_severity_filter", ["CRITICAL", "HIGH"],
             "string_list", "display", "Default severity filter"),
        _cfg("display.items_per_page", 25, "int", "display",
             "Default items per page"),
        _cfg("display.severity_colors",
             {"CRITICAL": "#dc3545", "HIGH": "#fd7e14",
              "MEDIUM": "#ffc107", "LOW": "#20c997"},
             "json", "display", "Severity colors (hex)"),

        # App branding
        _cfg("app.name", "CVE Threat Hunter", "string", "app", "Application name"),
        _cfg("app.support_email", "security@example.com", "string", "app",
             "Support email address"),
        _cfg("app.timezone_default", "Asia/Kolkata", "string", "app",
             "Default timezone"),
        _cfg("app.footer_text", "Internal cybersecurity tool",
             "string", "app", "Footer text"),
    ]
    op.bulk_insert(config_table, rows)

    # ---- taxonomy_value ----
    tax_table = sa.table(
        "taxonomy_value",
        sa.column("taxonomy", sa.String),
        sa.column("code", sa.String),
        sa.column("label", sa.String),
        sa.column("color", sa.String),
        sa.column("sort_order", sa.Integer),
        sa.column("is_active", sa.Boolean),
    )

    def tx(taxonomy, code, label, color=None, sort_order=0):
        return {
            "taxonomy": taxonomy, "code": code, "label": label,
            "color": color, "sort_order": sort_order, "is_active": True,
        }

    tax_rows = [
        tx("asset_criticality", "critical", "Critical", "#dc3545", 1),
        tx("asset_criticality", "high",     "High",     "#fd7e14", 2),
        tx("asset_criticality", "medium",   "Medium",   "#ffc107", 3),
        tx("asset_criticality", "low",      "Low",      "#20c997", 4),

        tx("asset_type", "server",          "Server",          None, 1),
        tx("asset_type", "application",     "Application",     None, 2),
        tx("asset_type", "network_device",  "Network Device",  None, 3),
        tx("asset_type", "database",        "Database",        None, 4),
        tx("asset_type", "endpoint",        "Endpoint",        None, 5),
        tx("asset_type", "container",       "Container",       None, 6),
        tx("asset_type", "cloud_service",   "Cloud Service",   None, 7),

        tx("match_status", "open",            "Open",            "#dc3545", 1),
        tx("match_status", "needs_review",    "Needs Review",    "#6f42c1", 2),
        tx("match_status", "mitigated",       "Mitigated",       "#28a745", 3),
        tx("match_status", "false_positive",  "False Positive",  "#6c757d", 4),
        tx("match_status", "accepted_risk",   "Accepted Risk",   "#17a2b8", 5),

        tx("match_confidence", "high",   "High",   "#28a745", 1),
        tx("match_confidence", "medium", "Medium", "#ffc107", 2),
        tx("match_confidence", "low",    "Low",    "#6c757d", 3),

        tx("match_type", "cpe_match",            "CPE Match",            None, 1),
        tx("match_type", "vendor_product_match", "Vendor/Product Match", None, 2),

        tx("mitigation_method", "patched",                "Patched",                None, 1),
        tx("mitigation_method", "upgraded",               "Upgraded",               None, 2),
        tx("mitigation_method", "removed",                "Removed",                None, 3),
        tx("mitigation_method", "configuration_change",   "Configuration Change",   None, 4),
        tx("mitigation_method", "compensating_control",   "Compensating Control",   None, 5),
        tx("mitigation_method", "accepted",               "Accepted as Risk",       None, 6),
    ]
    op.bulk_insert(tax_table, tax_rows)

    # ---- schedule_config ----
    sched_table = sa.table(
        "schedule_config",
        sa.column("job_name", sa.String),
        sa.column("enabled", sa.Boolean),
        sa.column("schedule_type", sa.String),
        sa.column("daily_time", sa.Time),
        sa.column("interval_minutes", sa.Integer),
        sa.column("timezone", sa.String),
    )

    def sc(name, hh, mm):
        return {
            "job_name": name, "enabled": True, "schedule_type": "daily",
            "daily_time": f"{hh:02d}:{mm:02d}:00",
            "interval_minutes": None, "timezone": "Asia/Kolkata",
        }

    op.bulk_insert(sched_table, [
        sc("cve_fetch",         2,  0),
        sc("cpe_refresh",       3,  0),
        sc("match_scan",        2, 30),
        sc("retention_cleanup", 4,  0),
    ])

    # ---- version_translations (starter set) ----
    vt_table = sa.table(
        "version_translations",
        sa.column("vendor", sa.String),
        sa.column("product", sa.String),
        sa.column("friendly_version", sa.String),
        sa.column("nvd_version", sa.String),
        sa.column("notes", sa.Text),
    )

    def vt(vendor, product, friendly, nvd, notes=None):
        return {
            "vendor": vendor, "product": product,
            "friendly_version": friendly, "nvd_version": nvd, "notes": notes,
        }

    op.bulk_insert(vt_table, [
        vt("microsoft", "windows_server", "2019", "10.0.17763",
           "NT build for Server 2019 RTM"),
        vt("microsoft", "windows_server", "2022", "10.0.20348",
           "NT build for Server 2022 RTM"),
        vt("microsoft", "windows_10", "22H2", "10.0.19045"),
        vt("microsoft", "windows_11", "23H2", "10.0.22631"),
    ])


def downgrade() -> None:
    op.execute("TRUNCATE TABLE version_translations")
    op.execute("TRUNCATE TABLE schedule_config")
    op.execute("TRUNCATE TABLE taxonomy_value")
    op.execute("TRUNCATE TABLE system_config")
