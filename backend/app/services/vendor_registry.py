import re
from typing import Any, Dict, List
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import encrypt_secret
from app.models.vendor import Vendor, VendorIntegration

settings = get_settings()


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


# Tuple format:
# (name, group_code, group_label, supports_url_rep, integration_availability, official_api, requires_sub, auth_req, capabilities, api_base_url, docs_url, reliability_weight)
WORLDWIDE_VENDORS: List[tuple] = [
    # A. Global Threat Intelligence and URL Reputation
    ("VirusTotal", "A", "Global Threat Intelligence & URL Reputation", True, "freemium_api", True, False, "API Key (x-apikey)", ["url_scan", "domain_rep", "ip_rep", "multi_engine"], "https://www.virustotal.com/api/v3", "https://docs.virustotal.com/reference/overview", 1.35),
    ("Google Safe Browsing", "A", "Global Threat Intelligence & URL Reputation", True, "freemium_api", True, False, "API Key (Google Cloud)", ["url_threat_lookup", "phishing", "malware"], "https://safebrowsing.googleapis.com/v4", "https://developers.google.com/safe-browsing/v4", 1.40),
    ("Microsoft Defender SmartScreen", "A", "Global Threat Intelligence & URL Reputation", True, "enterprise_api", True, True, "Microsoft Graph / Entra OAuth", ["url_reputation", "phishing", "browser_protection"], "https://graph.microsoft.com", "https://learn.microsoft.com/en-us/defender-endpoint/", 1.30),
    ("Cisco Talos Intelligence", "A", "Global Threat Intelligence & URL Reputation", True, "enterprise_api", True, True, "Cisco SecureX / API Token", ["url_reputation", "domain_rep", "ip_rep"], "https://talosintelligence.com", "https://talosintelligence.com/reputation_center", 1.25),
    ("FortiGuard Labs", "A", "Global Threat Intelligence & URL Reputation", True, "enterprise_api", True, True, "Fortinet Developer API Key", ["web_filtering", "url_categorization", "threat_feed"], "https://www.fortiguard.com", "https://www.fortiguard.com/webfilter", 1.20),
    ("Palo Alto Networks Advanced URL Filtering", "A", "Global Threat Intelligence & URL Reputation", True, "enterprise_api", True, True, "PAN-OS / Strata API Key", ["url_filtering", "phishing", "malware"], "https://api.strata.paloaltonetworks.com", "https://docs.paloaltonetworks.com", 1.25),
    ("Check Point ThreatCloud", "A", "Global Threat Intelligence & URL Reputation", True, "enterprise_api", True, True, "ThreatCloud API Key", ["url_reputation", "zero_day_phishing", "ioc_feed"], "https://rep.checkpoint.com", "https://sc1.checkpoint.com", 1.20),
    ("Trend Micro Site Safety Center", "A", "Global Threat Intelligence & URL Reputation", True, "enterprise_api", True, True, "Vision One API Token", ["url_categorization", "web_reputation"], "https://global.sitesafety.trendmicro.com", "https://automation.trendmicro.com", 1.15),
    ("Sophos Intelix", "A", "Global Threat Intelligence & URL Reputation", True, "freemium_api", True, True, "OAuth2 Client Credentials", ["url_lookup", "file_analysis", "static_ml"], "https://api.labs.sophos.com", "https://api.labs.sophos.com/doc/", 1.20),
    ("IBM X-Force Exchange", "A", "Global Threat Intelligence & URL Reputation", True, "freemium_api", True, False, "Basic Auth (API Key + Password)", ["url_rep", "ip_rep", "malware", "categorization"], "https://api.xforce.ibmcloud.com", "https://api.xforce.ibmcloud.com/doc/", 1.20),
    ("Kaspersky Threat Intelligence", "A", "Global Threat Intelligence & URL Reputation", True, "enterprise_api", True, True, "x-api-key (TIP Portal)", ["url_rep", "domain_rep", "apt_intel"], "https://opentip.kaspersky.com/api/v1", "https://opentip.kaspersky.com", 1.20),
    ("ESET Threat Intelligence", "A", "Global Threat Intelligence & URL Reputation", True, "enterprise_api", True, True, "OAuth2 Token", ["url_feed", "phishing_feed", "domain_rep"], "https://eti.eset.com", "https://eti.eset.com", 1.15),
    ("Bitdefender Threat Intelligence", "A", "Global Threat Intelligence & URL Reputation", True, "enterprise_api", True, True, "API Key", ["url_reputation", "phishing_feed", "ip_rep"], "https://api.threatintel.bitdefender.com", "https://www.bitdefender.com/business/", 1.15),
    ("McAfee WebAdvisor", "A", "Global Threat Intelligence & URL Reputation", False, "unsupported_url_api", False, True, "No Public URL API (Browser/Trellix GTI)", ["browser_extension_verdict"], "https://www.trellix.com", "https://www.trellix.com", 0.90),
    ("Norton Safe Web", "A", "Global Threat Intelligence & URL Reputation", False, "unsupported_url_api", False, True, "No Public REST URL API", ["consumer_web_rating"], "https://safeweb.norton.com", "https://safeweb.norton.com", 0.90),
    ("Webroot BrightCloud", "A", "Global Threat Intelligence & URL Reputation", True, "enterprise_api", True, True, "BrightCloud OEM API Key", ["url_categorization", "url_reputation", "ip_rep"], "https://brightcloud.com", "https://www.brightcloud.com/tools/url-ip-lookup.php", 1.15),
    ("URLhaus", "A", "Global Threat Intelligence & URL Reputation", True, "freemium_api", True, False, "Free Auth-Key (auth.abuse.ch)", ["malware_url_lookup", "payload_tracking", "ioc_feed"], "https://urlhaus-api.abuse.ch/v1", "https://urlhaus-api.abuse.ch/", 1.35),
    ("PhishTank", "A", "Global Threat Intelligence & URL Reputation", True, "feed_only", True, False, "App Key / Public Feed", ["phishing_url_feed", "verified_phish"], "https://checkurl.phishtank.com", "https://phishtank.org/api_info.php", 1.25),
    ("OpenPhish", "A", "Global Threat Intelligence & URL Reputation", True, "feed_only", True, False, "Public Community Feed / Commercial API", ["phishing_feed"], "https://openphish.com/feed.txt", "https://openphish.com", 1.25),
    ("AlienVault OTX", "A", "Global Threat Intelligence & URL Reputation", True, "freemium_api", True, False, "X-OTX-API-KEY", ["url_pulses", "domain_rep", "ip_rep"], "https://otx.alienvault.com/api/v1", "https://otx.alienvault.com/api", 1.20),
    ("Spamhaus", "A", "Global Threat Intelligence & URL Reputation", True, "public_free", True, False, "DNSBL Query / DQS Key", ["domain_blocklist_dbl", "ip_blocklist_zen"], "https://www.spamhaus.org", "https://www.spamhaus.org/dbl/", 1.30),
    ("SURBL", "A", "Global Threat Intelligence & URL Reputation", True, "public_free", True, False, "DNSBL Query (multi.surbl.org)", ["uri_reputation_dnsbl", "phishing", "malware"], "https://www.surbl.org", "https://www.surbl.org/lists", 1.20),
    ("Quad9", "A", "Global Threat Intelligence & URL Reputation", True, "public_free", True, False, "Public Protective DNS (9.9.9.9)", ["protective_dns_nxdomain", "threat_blocking"], "https://dns.quad9.net/dns-query", "https://www.quad9.net/service/service-addresses-and-features", 1.20),
    ("Cloudflare Radar", "A", "Global Threat Intelligence & URL Reputation", True, "public_free", True, False, "DoH Security Resolver & Radar Token", ["protective_dns_security", "domain_intel"], "https://security.cloudflare-dns.com/dns-query", "https://developers.cloudflare.com/radar/", 1.25),

    # B. Endpoint Security Vendors
    ("Microsoft Defender", "B", "Endpoint Security", False, "telemetry_only", True, True, "Microsoft Graph OAuth (EDR Telemetry)", ["edr_alerts", "device_isolation"], None, "https://learn.microsoft.com/en-us/defender-endpoint/", 1.0),
    ("CrowdStrike Falcon", "B", "Endpoint Security", False, "telemetry_only", True, True, "OAuth2 Client ID/Secret (Falcon API)", ["edr_telemetry", "ioc_management", "falcon_intel"], None, "https://falcon.crowdstrike.com", 1.0),
    ("SentinelOne", "B", "Endpoint Security", False, "telemetry_only", True, True, "Console API Token", ["edr_telemetry", "threat_containment"], None, "https://www.sentinelone.com", 1.0),
    ("ESET Endpoint Security", "B", "Endpoint Security", False, "telemetry_only", True, True, "ESET PROTECT API", ["endpoint_policy", "alert_sync"], None, "https://www.eset.com", 1.0),
    ("Bitdefender GravityZone", "B", "Endpoint Security", False, "telemetry_only", True, True, "GravityZone JSON-RPC API Key", ["endpoint_telemetry", "network_attack_defense"], None, "https://www.bitdefender.com", 1.0),
    ("Sophos Endpoint", "B", "Endpoint Security", False, "telemetry_only", True, True, "Sophos Central OAuth2", ["endpoint_alerts", "web_control_policy"], None, "https://developer.sophos.com", 1.0),
    ("Trend Micro Apex One", "B", "Endpoint Security", False, "telemetry_only", True, True, "Apex Central API Key", ["endpoint_policy", "udso_blocklist"], None, "https://automation.trendmicro.com", 1.0),
    ("Trellix", "B", "Endpoint Security", False, "telemetry_only", True, True, "Trellix ePO / XDR Token", ["edr_events", "tie_reputation"], None, "https://www.trellix.com", 1.0),
    ("Malwarebytes", "B", "Endpoint Security", False, "telemetry_only", True, True, "Nebula API OAuth2", ["endpoint_detections", "quarantine"], None, "https://www.malwarebytes.com", 1.0),
    ("VMware Carbon Black", "B", "Endpoint Security", False, "telemetry_only", True, True, "CBC API ID & Secret", ["edr_watchlists", "process_telemetry"], None, "https://developer.carbonblack.com", 1.0),
    ("WithSecure", "B", "Endpoint Security", False, "telemetry_only", True, True, "Elements API OAuth2", ["endpoint_events", "response_actions"], None, "https://connect.withsecure.com", 1.0),
    ("Check Point Harmony Endpoint", "B", "Endpoint Security", False, "telemetry_only", True, True, "Infinity Portal API Key", ["endpoint_url_policy", "forensics"], None, "https://www.checkpoint.com", 1.0),
    ("Kaspersky Endpoint Security", "B", "Endpoint Security", False, "telemetry_only", True, True, "KSC OpenAPI", ["endpoint_protection", "host_status"], None, "https://www.kaspersky.com", 1.0),
    ("Avast Business Security", "B", "Endpoint Security", False, "unsupported_url_api", False, True, "Business Hub Console", ["endpoint_av_status"], None, "https://www.avast.com/business", 0.9),
    ("AVG Business Security", "B", "Endpoint Security", False, "unsupported_url_api", False, True, "Business Hub Console", ["endpoint_av_status"], None, "https://www.avg.com/business", 0.9),
    ("Cybereason", "B", "Endpoint Security", False, "telemetry_only", True, True, "Cybereason REST Session", ["malop_alerts", "reputation_push"], None, "https://www.cybereason.com", 1.0),
    ("Cortex XDR", "B", "Endpoint Security", False, "telemetry_only", True, True, "x-xdr-auth-id + API Key", ["xdr_incidents", "ioc_sync"], None, "https://docs-cortex.paloaltonetworks.com", 1.0),

    # C. Network Security Vendors
    ("Cisco Secure Firewall", "C", "Network Security", False, "telemetry_only", True, True, "FMC REST API Token", ["firewall_url_block", "snort_alerts"], None, "https://developer.cisco.com", 1.0),
    ("Fortinet FortiGate", "C", "Network Security", False, "telemetry_only", True, True, "FortiOS REST Bearer Token", ["webfilter_enforcement", "external_blocklist"], None, "https://fndn.fortinet.net", 1.0),
    ("Palo Alto Networks", "C", "Network Security", False, "telemetry_only", True, True, "PAN-OS XML/REST Key", ["edl_enforcement", "ngfw_policy"], None, "https://pan.dev", 1.0),
    ("Check Point Quantum", "C", "Network Security", False, "telemetry_only", True, True, "Management API sid", ["gateway_url_filtering", "iot_feed"], None, "https://sc1.checkpoint.com", 1.0),
    ("Sophos Firewall", "C", "Network Security", False, "telemetry_only", True, True, "SFOS XML API", ["web_policy_push", "ips_logs"], None, "https://docs.sophos.com", 1.0),
    ("Juniper Networks", "C", "Network Security", False, "telemetry_only", True, True, "SRX / Security Director API", ["secintel_feed", "policy_enforcement"], None, "https://www.juniper.net", 1.0),
    ("Zscaler", "C", "Network Security", True, "enterprise_api", True, True, "ZIA API Key + Admin Auth", ["url_categorization", "cloud_proxy_block"], "https://zsapi.zscaler.net", "https://help.zscaler.com/zia/api", 1.2),
    ("Netskope", "C", "Network Security", True, "enterprise_api", True, True, "Netskope REST v2 Token", ["url_list_enforcement", "swg_events"], None, "https://docs.netskope.com", 1.1),
    ("Cloudflare", "C", "Network Security", False, "telemetry_only", True, True, "Cloudflare Zero Trust Bearer Token", ["gateway_dns_block", "http_policies"], "https://api.cloudflare.com/client/v4", "https://developers.cloudflare.com/api/", 1.1),
    ("Akamai", "C", "Network Security", False, "telemetry_only", True, True, "EdgeGrid Auth", ["etp_dns_block", "waf_rules"], None, "https://techdocs.akamai.com", 1.0),
    ("F5", "C", "Network Security", False, "telemetry_only", True, True, "iControl REST / Distributed Cloud", ["waf_policy", "bot_defense"], None, "https://clouddocs.f5.com", 1.0),
    ("Barracuda Networks", "C", "Network Security", False, "telemetry_only", True, True, "CloudGen Firewall API", ["web_filtering", "link_protection"], None, "https://campus.barracuda.com", 1.0),
    ("WatchGuard", "C", "Network Security", False, "telemetry_only", True, True, "WatchGuard Cloud API", ["firebox_blocklist", "webblocker"], None, "https://www.watchguard.com", 1.0),
    ("SonicWall", "C", "Network Security", False, "telemetry_only", True, True, "SonicOS API", ["cfs_url_enforcement", "capture_atp"], None, "https://www.sonicwall.com", 1.0),
    ("Forcepoint", "C", "Network Security", False, "telemetry_only", True, True, "Forcepoint Web Security API", ["swg_url_category", "policy_push"], None, "https://www.forcepoint.com", 1.0),
    ("Radware", "C", "Network Security", False, "telemetry_only", True, True, "Alteon / Cloud WAF API", ["ddos_telemetry", "waf_alerts"], None, "https://www.radware.com", 1.0),
    ("Darktrace", "C", "Network Security", False, "telemetry_only", True, True, "HMAC API Public/Private Key", ["ndr_model_breaches", "autonomous_response"], None, "https://www.darktrace.com", 1.0),

    # D. Cloud Security Vendors
    ("Microsoft Defender for Cloud", "D", "Cloud Security", False, "telemetry_only", True, True, "Azure OAuth2", ["cspm_alerts", "cloud_workload"], None, "https://learn.microsoft.com/en-us/azure/defender-for-cloud/", 1.0),
    ("AWS GuardDuty", "D", "Cloud Security", False, "telemetry_only", True, True, "AWS IAM SigV4", ["threat_intel_sets", "vpc_dns_findings"], None, "https://docs.aws.amazon.com/guardduty/", 1.0),
    ("AWS Security Hub", "D", "Cloud Security", False, "telemetry_only", True, True, "AWS IAM SigV4", ["asff_findings", "posture_aggregation"], None, "https://docs.aws.amazon.com/securityhub/", 1.0),
    ("Google Cloud Security Command Center", "D", "Cloud Security", False, "telemetry_only", True, True, "GCP Service Account OAuth2", ["cloud_findings", "event_threat_detection"], None, "https://cloud.google.com/security-command-center", 1.0),
    ("Wiz", "D", "Cloud Security", False, "telemetry_only", True, True, "OAuth2 GraphQL API", ["cnapp_issues", "attack_path"], None, "https://www.wiz.io", 1.0),
    ("Orca Security", "D", "Cloud Security", False, "telemetry_only", True, True, "Orca API Token", ["cnapp_alerts", "asset_exposure"], None, "https://orca.security", 1.0),
    ("Prisma Cloud", "D", "Cloud Security", False, "telemetry_only", True, True, "JWT Access Key/Secret", ["cspm_policies", "runtime_defense"], None, "https://pan.dev/prisma-cloud/", 1.0),
    ("Check Point CloudGuard", "D", "Cloud Security", False, "telemetry_only", True, True, "CloudGuard API Key/Secret", ["cloud_posture", "network_security"], None, "https://www.checkpoint.com", 1.0),
    ("Trend Micro Cloud One", "D", "Cloud Security", False, "telemetry_only", True, True, "Cloud One API Key", ["workload_security", "conformity"], None, "https://cloudone.trendmicro.com", 1.0),
    ("CrowdStrike Falcon Cloud Security", "D", "Cloud Security", False, "telemetry_only", True, True, "OAuth2 Falcon API", ["cspm_indicators", "container_runtime"], None, "https://www.crowdstrike.com", 1.0),
    ("Aqua Security", "D", "Cloud Security", False, "telemetry_only", True, True, "Aqua API Key/Secret", ["image_assurance", "runtime_audit"], None, "https://www.aquasec.com", 1.0),
    ("Sysdig", "D", "Cloud Security", False, "telemetry_only", True, True, "Sysdig Secure Bearer Token", ["falco_runtime_events", "vuln_scan"], None, "https://docs.sysdig.com", 1.0),
    ("Tenable Cloud Security", "D", "Cloud Security", False, "telemetry_only", True, True, "Tenable API Keys", ["cloud_iam_risks", "misconfigs"], None, "https://developer.tenable.com", 1.0),
    ("Qualys", "D", "Cloud Security", False, "telemetry_only", True, True, "Qualys Basic/Bearer Auth", ["vm_scans", "web_app_scanning"], None, "https://www.qualys.com/documentation/", 1.0),
    ("Rapid7", "D", "Cloud Security", False, "telemetry_only", True, True, "X-Api-Key (Insight Platform)", ["insightvm", "insightidr_iocs"], None, "https://docs.rapid7.com", 1.0),
    ("Lacework", "D", "Cloud Security", False, "telemetry_only", True, True, "Lacework API Key/Secret", ["polygraph_anomalies", "cloud_compliance"], None, "https://docs.lacework.net", 1.0),

    # E. Email and Phishing Security Vendors
    ("Proofpoint", "E", "Email & Phishing Security", False, "enterprise_api", True, True, "TAP Service Principal/Secret", ["tap_clicks_permitted", "url_defense"], None, "https://help.proofpoint.com", 1.15),
    ("Mimecast", "E", "Email & Phishing Security", False, "enterprise_api", True, True, "OAuth2 / HMAC App Key", ["ttp_url_logs", "url_protect"], None, "https://developer.services.mimecast.com", 1.15),
    ("Abnormal Security", "E", "Email & Phishing Security", False, "telemetry_only", True, True, "Bearer API Token", ["bec_threats", "phishing_cases"], None, "https://abnormalsecurity.com", 1.0),
    ("Cofense", "E", "Email & Phishing Security", False, "enterprise_api", True, True, "Cofense Intelligence API", ["phishing_iocs", "triage_reports"], None, "https://cofense.com", 1.1),
    ("Barracuda Email Protection", "E", "Email & Phishing Security", False, "telemetry_only", True, True, "Barracuda API Key", ["link_protection_logs", "email_incidents"], None, "https://www.barracuda.com", 1.0),
    ("Microsoft Defender for Office 365", "E", "Email & Phishing Security", False, "telemetry_only", True, True, "Microsoft Graph Security API", ["safelinks_telemetry", "phish_alerts"], None, "https://learn.microsoft.com", 1.1),
    ("Google Workspace Security", "E", "Email & Phishing Security", False, "telemetry_only", True, True, "Workspace Alert Center OAuth2", ["gmail_phishing_alerts", "rule_triggers"], None, "https://developers.google.com/workspace", 1.0),
    ("Cisco Secure Email", "E", "Email & Phishing Security", False, "telemetry_only", True, True, "SMA/ESA AsyncOS API", ["url_rewriting_logs", "outbreak_filters"], None, "https://developer.cisco.com", 1.0),
    ("Hornetsecurity", "E", "Email & Phishing Security", False, "telemetry_only", True, True, "365 Total Protection API", ["atp_link_scans", "mail_quarantine"], None, "https://www.hornetsecurity.com", 1.0),
    ("Vade", "E", "Email & Phishing Security", False, "telemetry_only", True, True, "Vade Cloud API", ["phishing_url_detection", "is_it_phish"], None, "https://www.vadesecure.com", 1.0),
    ("MXToolbox", "E", "Email & Phishing Security", True, "freemium_api", True, True, "Authorization API Key", ["mx_lookup", "spf_dkim_dmarc", "blacklist_check"], "https://api.mxtoolbox.com/api/v1", "https://mxtoolbox.com/c/products/mxtoolboxapi", 1.05),
    ("DNSFilter", "E", "Email & Phishing Security", True, "enterprise_api", True, True, "DNSFilter API Key", ["domain_categorization", "threat_blocking"], "https://api.dnsfilter.com", "https://api.dnsfilter.com/docs", 1.15),

    # F. Identity and Access Security Vendors
    ("Okta", "F", "Identity & Access Security", False, "telemetry_only", True, True, "SSWS / OAuth2 Token", ["auth_anomalies", "threatinsight_ips"], None, "https://developer.okta.com", 1.0),
    ("Microsoft Entra ID", "F", "Identity & Access Security", False, "telemetry_only", True, True, "Microsoft Graph OAuth2", ["risky_signins", "identity_protection"], None, "https://learn.microsoft.com/en-us/entra/", 1.0),
    ("Cisco Duo", "F", "Identity & Access Security", False, "telemetry_only", True, True, "Duo Admin API HMAC", ["mfa_logs", "trust_monitor"], None, "https://duo.com/docs/adminapi", 1.0),
    ("Ping Identity", "F", "Identity & Access Security", False, "telemetry_only", True, True, "PingOne OAuth2", ["sso_audit", "risk_policies"], None, "https://apidocs.pingidentity.com", 1.0),
    ("CyberArk", "F", "Identity & Access Security", False, "telemetry_only", True, True, "PAM REST Token", ["privileged_session_audit", "credential_rotation"], None, "https://docs.cyberark.com", 1.0),
    ("BeyondTrust", "F", "Identity & Access Security", False, "telemetry_only", True, True, "Password Safe OAuth2", ["privileged_access_logs"], None, "https://www.beyondtrust.com", 1.0),
    ("SailPoint", "F", "Identity & Access Security", False, "telemetry_only", True, True, "IdentityNow OAuth2", ["access_governance", "entitlement_audit"], None, "https://developer.sailpoint.com", 1.0),
    ("One Identity", "F", "Identity & Access Security", False, "telemetry_only", True, True, "Safeguard REST API", ["identity_governance"], None, "https://www.oneidentity.com", 1.0),
    ("IBM Security Verify", "F", "Identity & Access Security", False, "telemetry_only", True, True, "Verify OAuth2", ["adaptive_access", "identity_events"], None, "https://docs.verify.ibm.com", 1.0),
    ("Auth0", "F", "Identity & Access Security", False, "telemetry_only", True, True, "Management API JWT", ["attack_protection", "login_logs"], None, "https://auth0.com/docs/api", 1.0),
    ("JumpCloud", "F", "Identity & Access Security", False, "telemetry_only", True, True, "x-api-key", ["directory_insights", "sso_events"], None, "https://docs.jumpcloud.com", 1.0),

    # G. Digital Risk and Attack Surface Intelligence
    ("Recorded Future", "G", "Digital Risk & Attack Surface Intelligence", True, "enterprise_api", True, True, "X-RFToken", ["url_risk_score", "domain_intel", "threat_intel"], "https://api.recordedfuture.com/v2", "https://api.recordedfuture.com", 1.35),
    ("Google Threat Intelligence", "G", "Digital Risk & Attack Surface Intelligence", True, "enterprise_api", True, True, "x-apikey (GTI / Mandiant)", ["url_intel", "actor_attribution", "ioc_enrichment"], "https://www.virustotal.com/api/v3", "https://cloud.google.com/security/products/threat-intelligence", 1.35),
    ("Mandiant", "G", "Digital Risk & Attack Surface Intelligence", True, "enterprise_api", True, True, "Mandiant Advantage OAuth2", ["indicator_reputation", "apt_attribution"], "https://api.intelligence.mandiant.com", "https://docs.mandiant.com", 1.30),
    ("Flashpoint", "G", "Digital Risk & Attack Surface Intelligence", False, "enterprise_api", True, True, "Bearer API Token", ["darkweb_intel", "brand_exposure"], None, "https://docs.flashpoint.io", 1.1),
    ("Group-IB", "G", "Digital Risk & Attack Surface Intelligence", True, "enterprise_api", True, True, "Basic Auth (Threat Intel API)", ["phishing_kits", "compromised_domains"], None, "https://tap.group-ib.com", 1.2),
    ("SOCRadar", "G", "Digital Risk & Attack Surface Intelligence", True, "enterprise_api", True, True, "API Key", ["typosquatting", "brand_protection", "darkweb"], None, "https://socradar.io", 1.15),
    ("SecurityScorecard", "G", "Digital Risk & Attack Surface Intelligence", False, "enterprise_api", True, True, "Token Auth", ["domain_security_rating", "vendor_risk"], None, "https://securityscorecard.readme.io", 1.05),
    ("Bitsight", "G", "Digital Risk & Attack Surface Intelligence", False, "enterprise_api", True, True, "API Token", ["company_security_rating", "botnet_infections"], None, "https://help.bitsighttech.com", 1.05),
    ("RiskIQ", "G", "Digital Risk & Attack Surface Intelligence", True, "enterprise_api", True, True, "Microsoft Defender TI API", ["passive_dns", "whois", "certificates"], None, "https://learn.microsoft.com/en-us/defender/threat-intelligence/", 1.15),
    ("DomainTools", "G", "Digital Risk & Attack Surface Intelligence", True, "enterprise_api", True, True, "Iris Investigate HMAC/API Key", ["domain_risk_score", "whois_history", "passive_dns"], "https://api.domaintools.com", "https://www.domaintools.com/resources/api-documentation/", 1.25),
    ("WhoisXML API", "G", "Digital Risk & Attack Surface Intelligence", True, "freemium_api", True, False, "apiKey Parameter", ["whois_lookup", "domain_age", "dns_history", "threat_intel"], "https://www.whoisxmlapi.com/whoisserver/WhoisService", "https://whois.whoisxmlapi.com/documentation/making-requests", 1.15),
    ("GreyNoise", "G", "Digital Risk & Attack Surface Intelligence", True, "freemium_api", True, False, "key Header (Community Free / Paid)", ["ip_noise_classification", "riot_benign_check"], "https://api.greynoise.io/v3", "https://docs.greynoise.io", 1.20),
    ("Shodan", "G", "Digital Risk & Attack Surface Intelligence", True, "freemium_api", True, True, "key Query Parameter", ["host_ports", "banners", "vuln_cves"], "https://api.shodan.io", "https://developer.shodan.io/api", 1.20),
    ("Censys", "G", "Digital Risk & Attack Surface Intelligence", True, "freemium_api", True, False, "API ID + Secret (Basic Auth)", ["host_certs", "open_services", "tls_intel"], "https://search.censys.io/api/v2", "https://search.censys.io/api", 1.15),
    ("Criminal IP", "G", "Digital Risk & Attack Surface Intelligence", True, "freemium_api", True, False, "x-api-key", ["domain_scan", "ip_score", "phishing_score"], "https://api.criminalip.io/v1", "https://www.criminalip.io/developer/api/post-domain-scan", 1.15),
    ("LeakIX", "G", "Digital Risk & Attack Surface Intelligence", True, "freemium_api", True, False, "api-key Header", ["exposed_services", "data_leaks"], "https://leakix.net/api", "https://leakix.net/api-docs", 1.10),
    ("SecurityTrails", "G", "Digital Risk & Attack Surface Intelligence", True, "freemium_api", True, False, "APIKEY Header", ["dns_history", "subdomains", "associated_domains"], "https://api.securitytrails.com/v1", "https://docs.securitytrails.com", 1.15),

    # H. DNS, IP and Domain Intelligence
    ("Google Public DNS", "H", "DNS, IP & Domain Intelligence", True, "public_free", True, False, "Public JSON DoH (dns.google)", ["dns_resolution", "dnssec_validation"], "https://dns.google/resolve", "https://developers.google.com/speed/public-dns/docs/doh/json", 1.10),
    ("IPQualityScore", "H", "DNS, IP & Domain Intelligence", True, "freemium_api", True, False, "Private API Key", ["malicious_url_scanner", "ip_fraud_score", "proxy_vpn_detect"], "https://www.ipqualityscore.com/api/json", "https://www.ipqualityscore.com/documentation/malicious-url-scanner-api/overview", 1.25),
    ("AbuseIPDB", "H", "DNS, IP & Domain Intelligence", True, "freemium_api", True, False, "Key Header", ["ip_abuse_confidence", "isp_usage", "reports"], "https://api.abuseipdb.com/api/v2", "https://docs.abuseipdb.com/", 1.25),
    ("IPinfo", "H", "DNS, IP & Domain Intelligence", True, "freemium_api", True, False, "Bearer Token (Free tier available)", ["ip_geolocation", "asn_org", "privacy_flags"], "https://ipinfo.io", "https://ipinfo.io/developers", 1.15),
    ("MaxMind", "H", "DNS, IP & Domain Intelligence", True, "freemium_api", True, True, "Account ID + License Key / GeoLite2", ["geoip", "asn", "anonymous_ip"], "https://geoip.maxmind.com", "https://dev.maxmind.com", 1.15),
    ("DNSDB", "H", "DNS, IP & Domain Intelligence", True, "enterprise_api", True, True, "X-API-Key (Farsight/DomainTools)", ["passive_dns_rrset", "rdata_history"], "https://api.dnsdb.info", "https://docs.dnsdb.info", 1.15),

    # I. Browser and Mobile Security
    ("Google Play Protect", "I", "Browser & Mobile Security", False, "unsupported_url_api", False, False, "Android Device / Play Console Only", ["apk_malware_scan"], None, "https://developers.google.com/android/play-protect", 0.9),
    ("Trend Micro Mobile Security", "I", "Browser & Mobile Security", False, "telemetry_only", True, True, "Trend Vision One Mobile", ["mobile_web_threat", "app_rep"], None, "https://www.trendmicro.com", 1.0),
    ("Lookout", "I", "Browser & Mobile Security", False, "telemetry_only", True, True, "Mobile Risk API OAuth2", ["mobile_phishing", "app_risk"], None, "https://www.lookout.com", 1.0),
    ("Zimperium", "I", "Browser & Mobile Security", False, "telemetry_only", True, True, "zConsole API Token", ["mobile_threat_defense", "phishing_alerts"], None, "https://www.zimperium.com", 1.0),
    ("Cisco Secure Access", "I", "Browser & Mobile Security", True, "enterprise_api", True, True, "Umbrella / Secure Access OAuth2", ["domain_disposition", "sse_enforcement"], "https://api.umbrella.com", "https://developer.cisco.com/docs/cloud-security/", 1.2),
    ("Cloudflare Browser Isolation", "I", "Browser & Mobile Security", False, "telemetry_only", True, True, "Cloudflare Zero Trust Token", ["isolated_browsing_policy"], None, "https://developers.cloudflare.com/cloudflare-one/policies/browser-isolation/", 1.0),

    # J. Industrial and OT Security
    ("Nozomi Networks", "J", "Industrial & OT Security", False, "telemetry_only", True, True, "Vantage / Guardian API Key", ["ot_asset_inventory", "ics_alerts"], None, "https://www.nozominetworks.com", 1.0),
    ("Claroty", "J", "Industrial & OT Security", False, "telemetry_only", True, True, "xDome / CTD API Token", ["ot_visibility", "ics_vulnerabilities"], None, "https://claroty.com", 1.0),
    ("Dragos", "J", "Industrial & OT Security", False, "telemetry_only", True, True, "Dragos Platform API Key", ["ics_threat_intel", "ot_detections"], None, "https://www.dragos.com", 1.0),
    ("Armis", "J", "Industrial & OT Security", False, "telemetry_only", True, True, "Centrix API Secret", ["iot_ot_risk", "unmanaged_devices"], None, "https://www.armis.com", 1.0),
    ("TXOne Networks", "J", "Industrial & OT Security", False, "telemetry_only", True, True, "SageOne / Stellar API", ["ot_endpoint_protection"], None, "https://www.txone.com", 1.0),
    ("Fortinet OT Security", "J", "Industrial & OT Security", False, "telemetry_only", True, True, "FortiGate / FortiAnalyzer API", ["ics_ips_signatures", "ot_segmentation"], None, "https://www.fortinet.com/solutions/industries/scada-industrial-control-systems", 1.0),
    ("Microsoft Defender for IoT", "J", "Industrial & OT Security", False, "telemetry_only", True, True, "Azure OAuth2", ["ot_sensor_alerts", "ics_topology"], None, "https://learn.microsoft.com/en-us/azure/defender-for-iot/", 1.0),
    ("Cisco Cyber Vision", "J", "Industrial & OT Security", False, "telemetry_only", True, True, "Cyber Vision Center x-token-id", ["ics_flows", "ot_vulnerability_map"], None, "https://developer.cisco.com", 1.0),
    ("Tenable OT Security", "J", "Industrial & OT Security", False, "telemetry_only", True, True, "ICP API Key", ["ics_policy_alerts", "plc_tracking"], None, "https://www.tenable.com/products/tenable-ot", 1.0),

    # K. Physical Security and Access Control
    ("HID Global", "K", "Physical Security & Access Control", False, "unsupported_url_api", True, True, "HID Origo API (Physical Access)", ["badge_credentials", "reader_telemetry"], None, "https://www.hidglobal.com", 0.9),
    ("Genetec", "K", "Physical Security & Access Control", False, "unsupported_url_api", True, True, "Security Center WebSDK", ["video_vms", "access_control_events"], None, "https://www.genetec.com", 0.9),
    ("Johnson Controls", "K", "Physical Security & Access Control", False, "unsupported_url_api", True, True, "C-CURE / Tyco API", ["building_access_events"], None, "https://www.johnsoncontrols.com", 0.9),
    ("Honeywell", "K", "Physical Security & Access Control", False, "unsupported_url_api", True, True, "Pro-Watch / Forge API", ["facility_access_control"], None, "https://buildings.honeywell.com", 0.9),
    ("Bosch Security Systems", "K", "Physical Security & Access Control", False, "unsupported_url_api", True, True, "BVMS / Access API", ["intrusion_cameras", "access_events"], None, "https://www.boschsecurity.com", 0.9),
    ("Axis Communications", "K", "Physical Security & Access Control", False, "unsupported_url_api", True, True, "VAPIX Device API", ["ip_camera_health", "door_controllers"], None, "https://www.axis.com", 0.9),
    ("Verkada", "K", "Physical Security & Access Control", False, "unsupported_url_api", True, True, "Command REST API Key", ["camera_status", "access_events"], None, "https://apidocs.verkada.com", 0.9),
    ("Gallagher Security", "K", "Physical Security & Access Control", False, "unsupported_url_api", True, True, "Command Centre REST + Client Cert", ["site_access_alarms"], None, "https://security.gallagher.com", 0.9),
    ("Suprema", "K", "Physical Security & Access Control", False, "unsupported_url_api", True, True, "BioStar 2 API", ["biometric_access_logs"], None, "https://www.suprema.com", 0.9),
    ("LenelS2", "K", "Physical Security & Access Control", False, "unsupported_url_api", True, True, "OnGuard OpenAccess API", ["badge_access_events"], None, "https://www.lenels2.com", 0.9),
]

# Pre-configured public zero-key providers enabled by default (honest, real open resolvers/DNSBLs)
DEFAULT_ENABLED_FREE_SLUGS = {
    "spamhaus",
    "surbl",
    "quad9",
    "cloudflare-radar",
    "google-public-dns",
    "ipinfo",
}

ENV_KEY_MAP = {
    "virustotal": ("VIRUSTOTAL_API_KEY", None),
    "google-safe-browsing": ("GOOGLE_SAFE_BROWSING_API_KEY", None),
    "alienvault-otx": ("ALIENVAULT_OTX_API_KEY", None),
    "abuseipdb": ("ABUSEIPDB_API_KEY", None),
    "ipinfo": ("IPINFO_TOKEN", None),
    "shodan": ("SHODAN_API_KEY", None),
    "whoisxml-api": ("WHOISXML_API_KEY", None),
    "ibm-x-force-exchange": ("IBM_XFORCE_KEY", "IBM_XFORCE_PASSWORD"),
    "urlhaus": ("URLHAUS_AUTH_KEY", None),
    "ipqualityscore": ("IPQUALITYSCORE_API_KEY", None),
    "securitytrails": ("SECURITYTRAILS_API_KEY", None),
    "criminal-ip": ("CRIMINALIP_API_KEY", None),
}


def seed_vendors(db: Session) -> int:
    existing = {v.slug: v for v in db.query(Vendor).all()}
    inserted = 0
    for item in WORLDWIDE_VENDORS:
        (
            name, g_code, g_label, supports_url, avail, official_api,
            req_sub, auth_req, caps, base_url, docs_url, rel_weight
        ) = item
        slug = _slug(name)
        if slug in existing:
            ev = existing[slug]
            if ev.integration_availability != avail or ev.auth_requirements != auth_req or ev.api_base_url != base_url:
                ev.integration_availability = avail
                ev.auth_requirements = auth_req
                ev.api_base_url = base_url
                if ev.integration and not ev.integration.encrypted_api_key and avail != "public_free":
                    ev.integration.is_configured = False
                    ev.integration.is_enabled = False
                    ev.integration.connection_health = "unconfigured"
            continue

        vendor = Vendor(
            slug=slug,
            name=name,
            vendor_group=g_code,
            vendor_category=g_label,
            supports_url_reputation=supports_url,
            integration_availability=avail,
            official_api_available=official_api,
            requires_subscription=req_sub,
            auth_requirements=auth_req,
            supported_capabilities=caps,
            api_base_url=base_url,
            docs_url=docs_url,
            reliability_weight=rel_weight,
        )
        db.add(vendor)
        db.flush()

        env_key = ""
        env_secret = ""
        if slug in ENV_KEY_MAP:
            k_attr, s_attr = ENV_KEY_MAP[slug]
            env_key = getattr(settings, k_attr, "") or ""
            if s_attr:
                env_secret = getattr(settings, s_attr, "") or ""

        is_free_default = slug in DEFAULT_ENABLED_FREE_SLUGS
        is_configured = bool(env_key) or (avail == "public_free")
        is_enabled = bool(env_key) or is_free_default

        if not supports_url:
            health = "not_supported"
        elif is_configured:
            health = "healthy" if is_enabled else "unconfigured"
        else:
            health = "unconfigured"

        db.add(
            VendorIntegration(
                vendor_id=vendor.id,
                is_enabled=is_enabled,
                is_configured=is_configured,
                encrypted_api_key=encrypt_secret(env_key) if env_key else "",
                encrypted_api_secret=encrypt_secret(env_secret) if env_secret else "",
                connection_health=health,
            )
        )
        inserted += 1

    if inserted or existing:
        db.commit()
    return inserted
