"""Full 415-class taxonomy and check dispatch."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Awaitable, Callable

_TAXONOMY = """
1|SQL Injection;2|Blind SQLi;3|Error-based SQLi;4|Union-based SQLi;5|Stacked queries;6|Out-of-band SQLi;
7|NoSQL Injection;8|ORM Injection;9|LDAP Injection;10|XPath Injection;11|Command Injection;12|Blind OS Command Injection;
13|Argument Injection;14|SSTI;15|SSTI to RCE;16|XSS Reflected;17|XSS Stored;18|XSS DOM-based [INFO ONLY];19|XSS mXSS;20|XSS Self-XSS;
21|XSS Blind;22|HTML Injection;23|CSS Injection;24|CRLF Injection;25|HTTP Response Splitting;26|Log Injection;
27|Email Header Injection;28|Formula Injection (CSV);29|Template Injection (client);30|XXE In-band;31|XXE Blind/OOB;
32|XInclude Injection;33|SSRF Basic;34|SSRF Blind;35|SSRF Gopher;36|SSRF DNS Rebinding;37|SSRF via PDF renderer;
38|SSRF via webhook;39|LFI;40|RFI;41|Path Traversal;42|PHP Wrapper Injection;43|Log Poisoning to RCE;
44|Session File Poisoning;45|Shellshock;46|Expression Language Injection;47|ReDoS;48|YAML Deserialization;
49|XML Bomb;50|Prototype Pollution;51|Prototype Pollution to XSS;52|Prototype Pollution to RCE;
53|IDOR;54|BOLA;55|BFLA;56|Privilege Escalation Vertical;57|Privilege Escalation Horizontal;58|Mass Assignment;
59|Forced Browsing;60|Directory Traversal (authz);61|Missing Function-Level Access Control;62|IDOR via UUID guess;
63|Path-Based Access Control Bypass;64|HTTP Method Bypass;65|Case-Sensitivity Bypass;66|URL Encoding Bypass;
67|Trailing Dot/Space Bypass;68|Referer-Based Access Control;69|IP-Based Access Control Bypass [INFO ONLY];70|Username Enumeration;
71|Weak Password Policy;72|No Rate Limit on Login;73|Credential Stuffing Surface;74|Password Reset Poisoning;
75|Password Reset Token Predictable;76|Password Reset Token No Expiry;77|Password Reset Token Not Bound;
78|Session Fixation;79|Session Hijacking;80|Missing Logout Invalidation;81|Remember-Me Token Weak;
82|MFA Bypass Replay;83|MFA Bypass Response Manipulation;84|MFA Bypass Code Brute;85|OTP Leakage in Response;
86|Weak Password Hashing;87|Plaintext Password Storage;88|Password Change Without Current;89|Account Takeover via Email Change;
90|JWT alg:none;91|JWT Weak HMAC Secret;92|JWT kid Injection;93|JWT JWK Injection;94|JWT jku/x5u Hijack;
95|JWT Algorithm Confusion;96|JWT No Expiry;97|JWT Secret in Source;98|OAuth redirect_uri Bypass;99|OAuth Missing state;
100|OAuth Implicit Flow;101|OAuth Scope Escalation;102|SAML XSW;103|SAML XML Signature Bypass;104|SAML Assertion Replay;
105|Social Login Account Linking;106|Cookie Missing Secure;107|Cookie Missing HttpOnly;108|Cookie Missing SameSite;
109|Cookie Domain Too Broad;110|Session ID in URL;111|Session ID Predictable;112|Session Never Expires;
113|Session Not Rotated on Login;114|Session Not Rotated on PrivChange;115|CSRF;116|CSRF Token Not Verified;
117|CSRF Token Predictable;118|CSRF Token Reusable;119|CSRF JSON Endpoint;120|Clickjacking;121|Likejacking;
122|Cursorjacking;123|Drag-and-Drop Hijacking;124|Reverse Tabnabbing;125|postMessage No Origin Check;
126|postMessage Wildcard Target;127|DOM Clobbering;128|DOM XSS via innerHTML [INFO ONLY];129|Web Storage Leak;130|JSONP Abuse;
131|Cross-Site Script Inclusion;132|CSS Exfiltration;133|Cross-Origin Leak via opener;134|CORS Wildcard + Credentials;
135|CORS Origin Reflection;136|CORS Null Origin Allowed;137|CORS Subdomain Wildcard;138|CORS Prefix/Suffix Match;
139|CORS Trailing Dot Bypass;140|Missing HSTS;141|HSTS Too Short max-age;142|Missing CSP;143|CSP Only upgrade-insecure-requests;
144|CSP unsafe-inline;145|CSP unsafe-eval;146|CSP Wildcard Script Source;147|CSP Bypass via JSONP;148|CSP Bypass via Base Tag;
149|Missing X-Frame-Options;150|Missing X-Content-Type-Options;151|Missing Referrer-Policy;152|Missing Permissions-Policy;
153|Missing COOP;154|Missing CORP;155|TLS 1.0/1.1 Accepted;156|Weak Cipher Suite;157|TLS Cert Expired;
158|TLS Cert Wrong Host;159|Self-Signed Cert;160|Missing Chain Certificate;161|SSL Strip Surface;
162|Mixed Content Active;163|Mixed Content Passive;164|Upgrade-Insecure-Requests absent;165|HSTS Preload Not Submitted;
166|Request Smuggling CL.TE;167|Request Smuggling TE.CL;168|Request Smuggling TE.TE;169|Request Splitting;
170|Host Header Injection;171|Host Header Password Reset;172|Host Header Cache Poisoning;173|X-Forwarded-Host Injection;
174|X-Forwarded-For Spoofing;175|Cache Poisoning Unkeyed Header;176|Cache Poisoning Cookie;177|Web Cache Deception;
178|HTTP/2 Request Smuggling;179|HTTP/2 HPACK Bomb;180|HTTP/2 Downgrade to 1.1;181|H2C Smuggling;182|WebSocket Hijacking;
183|WebSocket Smuggling;184|Unrestricted File Upload;185|Extension Filter Bypass;186|MIME Check Bypass;
187|Magic Byte Bypass;188|Path Traversal in Upload;189|Filename Injection;190|Null Byte Upload;191|SVG Upload XSS;
192|HTML Upload XSS;193|ZIP Slip;194|ZIP Bomb;195|ImageTragick;196|PDF.js Exploit;197|XXE via DOCX/XLSX;
198|Arbitrary File Write;199|Arbitrary File Read;200|File Download IDOR;201|Race Condition Coupon Redeem;
202|Race Condition Withdraw;203|Race Condition Registration;204|Price Manipulation;205|Quantity Tampering;
206|Currency Confusion;207|Discount Stacking;208|Payment Bypass;209|Order Status Tampering;210|Refund Abuse;
211|Workflow Bypass;212|Trial Reset Abuse;213|Referral Self-Credit;214|Rating Manipulation;215|Inventory Bypass;
216|Account Enumeration;217|OTP Bypass via Unicode;218|Password Bypass via Unicode;219|TOCTOU;220|Insufficient Anti-Automation;
221|.env Exposed;222|.git Exposed;223|.svn Exposed;224|.DS_Store Exposed;225|Backup File Exposed;226|DB Dump Exposed;
227|Config File Exposed;228|phpinfo Exposed;229|Server Status Exposed;230|Directory Listing;231|Source Map Exposed;
232|Composer Manifest Exposed;233|Composer Lock Exposed;234|installed.json Exposed;235|package.json Exposed;
236|vendor Directory Served;237|API Swagger Exposed;238|GraphQL Introspection;239|Actuator Endpoints;
240|Debug Endpoint;241|Verbose Errors;242|Server Version Header;243|X-Powered-By Leak;244|PHP Version in Error;
245|Framework Version;246|Comment Leak;247|Email in HTML;248|Phone in HTML;249|Employee Names in JS;
250|API Keys in JS;251|JWT in JS;252|Firebase URL Exposed;253|S3 Bucket Name in JS;254|Bucket Listing Enabled;
255|S3 Bucket Writable;256|Log File Exposed;257|Customer Data in 404;258|Memory Leak;259|Autocomplete on Password Field;
260|Subdomain Takeover;261|Subdomain Takeover S3;262|Subdomain Takeover Heroku;263|Subdomain Takeover GitHub Pages;
264|Subdomain Takeover Azure;265|Subdomain Takeover Shopify;266|DNS Zone Transfer AXFR;267|DNSSEC Missing;
268|DNS Wildcard;269|NS Misconfiguration;270|MX Misconfiguration;271|SPF Missing;272|SPF Too Permissive;
273|SPF Lookup Limit;274|DMARC Missing;275|DMARC p=none;276|DKIM Missing;277|MTA-STS Missing;278|TLS-RPT Missing;
279|BIMI Missing;280|Open Resolver;281|DNS Rebinding Surface;282|Internal IP Disclosure;283|Origin IP Exposed;
284|CDN Misconfiguration;285|Excessive Data Exposure;286|Mass Assignment (API);287|Broken Object Level Authz;
288|Broken Function Level Authz;289|Improper Assets Management;290|GraphQL Introspection Enabled;
291|GraphQL Field Suggestions;292|GraphQL Batching Attack;293|GraphQL Alias Overloading;294|GraphQL Depth Attack;
295|GraphQL Injection;296|GraphQL IDOR;297|GraphQL CSRF;298|GraphQL Subscription Leak;299|REST Verb Tampering;
300|REST Content-Type Bypass;301|REST JSONP Callback;302|REST HTTP Method Override;303|API Key in URL;
304|API Key in Query;305|No Rate Limit on API;306|Improper Error Handling;307|Versioning Bypass;
308|PHP Deserialization;309|Java Deserialization;310|.NET Deserialization;311|Python Pickle;312|Ruby Marshal;
313|YAML Deserialization;314|PHAR Deserialization;315|Node Deserialization;316|Weak Hashing MD5/SHA1;
317|Unsalted Password Hash;318|ECB Mode Usage;319|Static IV;320|Hardcoded Encryption Key;321|Weak Random;
322|Timing Attack on Comparison;323|Padding Oracle;324|Insecure Key Storage;325|Broken JWT Signature Check;
326|ReDoS;327|Billion Laughs XML;328|ZIP Bomb;329|GraphQL Depth Attack;330|Slowloris;331|Large Payload;
332|Hash Collision;333|No Anti-Automation;334|Captcha Bypassable;335|Rate Limit Missing;336|Rate Limit Bypass via Header;
337|Rate Limit Bypass via Case;338|Rate Limit Bypass via Unicode;339|Credential Stuffing Surface;
340|Scraping Full Data via Pagination;341|PII in Response;342|PII in HTML;343|PII in Logs;344|PII in URL;
345|GDPR Data Not Deletable;346|Data Retention Unlimited;347|Third-Party Tracking No Consent;
348|IP Disclosure to Third Party;349|Cookie Consent Missing;350|Geolocation Captured No Consent;
351|Session Recording No Notice;352|Email in Cert SANs;353|Debug Mode in Production;354|Default Credentials;
355|Admin Panel Public [INFO ONLY];356|phpMyAdmin Public;357|Adminer Public;358|Actuator Public;359|Jenkins Public;
360|GitLab/GitHub Self-Hosted;361|Kubernetes Dashboard;362|Docker API Exposed;363|Redis Open;364|MongoDB Open;
365|Elasticsearch Open;366|Memcached Open;367|MySQL Open;368|PostgreSQL Open;369|SSH Default Port Open;
370|FTP Anonymous;371|Port Surface Large;372|Wildcard CORS on API;373|Sensitive Data in localStorage;
374|Sensitive Data in sessionStorage;375|Sensitive Data in IndexedDB;376|Cache Not Cleared on Logout;
377|Browser Cache Serves Auth Page;378|No Cache-Control on HTML;379|Cache-Control public on Auth Page;
380|Service Worker Cache Poisoning;381|Vulnerable JS Library;382|Vulnerable PHP Package;383|Typosquatted Dependency;
384|Dependency Confusion;385|CDN Without SRI;386|CDN Subdomain Takeover;387|Third-Party Script XSS;
388|Analytics Data Leak;389|Iframe Third-Party;390|Third-Party Webhook Leak;391|Deep Link Hijack;
392|Universal Link Not Verified;393|Insecure Local Storage (Android);394|Backup Enabled (Android);
395|Exported Activity;396|Hardcoded Secret in APK;397|Certificate Pinning Missing;398|WebView JavaScript Interface;
399|Race Condition;400|TOCTOU;401|Circular Redirect;402|Open Redirect;403|Open Redirect Chain;
404|Open Redirect via //;405|Open Redirect via @;406|Open Redirect via Unicode;407|CRLF in Redirect;
408|Self-Referencing Redirect;409|Duplicate Content;410|Sitemap Cross-Domain;411|Canonical Missing;
412|robots.txt Misconfiguration;413|security.txt Missing;414|Dead Link;415|www DNS Missing
"""

CATEGORY_RANGES = [
    (1,52,"injection"),(53,69,"access"),(70,105,"authentication"),(106,114,"session"),
    (115,133,"client-side"),(134,154,"headers"),(155,165,"transport"),(166,183,"request"),
    (184,200,"file"),(201,220,"logic"),(221,259,"disclosure"),(260,284,"infrastructure"),
    (285,307,"api"),(308,315,"deserialization"),(316,325,"cryptography"),(326,332,"dos"),
    (333,340,"automation"),(341,352,"privacy"),(353,372,"config"),(373,380,"storage"),
    (381,390,"supply-chain"),(391,398,"mobile"),(399,415,"meta"),
]

def category_of(cid: int) -> str:
    for lo, hi, name in CATEGORY_RANGES:
        if lo <= cid <= hi:
            return name
    return "unknown"

def _load() -> dict[int, str]:
    out: dict[int, str] = {}
    for chunk in _TAXONOMY.replace("\n", "").split(";"):
        chunk = chunk.strip()
        if not chunk or "|" not in chunk:
            continue
        cid, name = chunk.split("|", 1)
        out[int(cid.strip())] = name.strip()
    return out

CLASSES: dict[int, str] = _load()
CATEGORY_OF: dict[int, str] = {cid: category_of(cid) for cid in CLASSES}

Handler = Callable[[object], Awaitable[None]]

@dataclass(slots=True)
class CheckSpec:
    ids: tuple[int, ...]
    func: Handler

CHECKS: list[CheckSpec] = []
_SEEN: set[Handler] = set()

def register(*ids: int):
    def deco(fn: Handler) -> Handler:
        if fn not in _SEEN:
            _SEEN.add(fn)
            CHECKS.append(CheckSpec(tuple(ids), fn))
        return fn
    return deco

def implemented_ids() -> set[int]:
    out: set[int] = set()
    for spec in CHECKS:
        out.update(spec.ids)
    return out


def load_plugins(plugin_dir: str = "plugins") -> int:
    """Load extra check modules from plugins/ at startup."""
    import importlib.util, os
    loaded = 0
    if not os.path.isdir(plugin_dir):
        return 0
    for name in os.listdir(plugin_dir):
        if not name.endswith(".py") or name.startswith("_"):
            continue
        path = os.path.join(plugin_dir, name)
        spec = importlib.util.spec_from_file_location(name[:-3], path)
        if spec and spec.loader:
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            loaded += 1
    return loaded
