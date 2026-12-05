'use strict';
/* Engagement specs: methodology + authorized-testing command references.
 * {T} in a command is replaced by the target the user enters.
 * These are references for AUTHORIZED engagements — nothing runs in the browser. */

export const NETWORK = {
  id: 'net-pentest', title: 'Network Pentest', icon: '🛰️',
  kicker: 'INFRASTRUCTURE // NETWORK',
  desc: 'Test network, firewall, ports, routers and servers. Methodology, checklist, and ready-to-run tool commands for authorized infrastructure assessments.',
  targetLabel: 'TARGET (IP / CIDR / HOST)', targetPlaceholder: '10.0.0.0/24  or  host.example.com',
  phases: [
    ['Scoping & Recon', ['Confirm scope & rules of engagement (written)', 'Passive OSINT on IP ranges / ASNs', 'DNS enumeration & zone-transfer check', 'Identify live hosts (host discovery)']],
    ['Port & Service Scan', ['Full TCP port scan (all 65535)', 'Top UDP ports scan', 'Service & version detection', 'OS fingerprinting']],
    ['Enumeration', ['Enumerate SMB / NetBIOS shares', 'Enumerate SNMP (default communities)', 'Banner-grab exposed services', 'Check default/weak service creds (authorized)']],
    ['Firewall & Routing', ['Map firewall rule coverage / egress filtering', 'Check for IPv6 exposure', 'Identify router / mgmt interfaces (SSH/Telnet/SNMP)', 'Review VLAN / segmentation']],
    ['Vuln ID & Reporting', ['Map services to known CVEs', 'Validate findings (non-destructive)', 'Capture evidence', 'Draft remediation & risk ratings']],
  ],
  tracks: [{
    name: 'Network',
    tools: [
      ['Host discovery', [['nmap -sn {T}', 'ping sweep / live hosts'], ['fping -a -g {T}', 'alive hosts in a range']]],
      ['Port scanning', [['nmap -sS -p- --min-rate 2000 -oA tcp {T}', 'full TCP SYN scan'], ['nmap -sU --top-ports 100 -oA udp {T}', 'top UDP ports'], ['sentinel scan {T}', 'SENTINEL built-in scanner']]],
      ['Service / OS', [['nmap -sV -sC -O -oA svc {T}', 'versions, default scripts, OS'], ['whatweb {T}', 'web tech fingerprint']]],
      ['Vuln checks', [['nmap --script vuln {T}', 'NSE vuln scripts'], ['nuclei -target {T}', 'templated checks']]],
      ['SMB / SNMP', [['enum4linux-ng {T}', 'SMB/NetBIOS enum'], ['smbclient -L //{T} -N', 'list shares'], ['snmpwalk -v2c -c public {T}', 'SNMP walk']]],
    ],
    techniques: [
      ['SYN vs connect scan', 'SYN (-sS) is faster and stealthier but needs root; connect (-sT) works unprivileged.'],
      ['UDP is slow & lossy', 'UDP scans need longer timeouts; focus on top ports (DNS, SNMP, NTP, IKE).'],
      ['Firewalking / egress', 'Compare inbound vs outbound reachability to map filtering; test which egress ports are allowed.'],
      ['Default SNMP communities', '`public` / `private` often expose device config and routing tables.'],
    ],
  }],
};

export const WEBAPP = {
  id: 'web-pentest', title: 'Web App Pentest', icon: '🕸️',
  kicker: 'APPSEC // WEB & API',
  desc: 'Test websites, login, databases, APIs, SQL Injection and XSS. OWASP-aligned methodology with command references; pair with the Payload Vault and Header Audit.',
  targetLabel: 'TARGET URL', targetPlaceholder: 'https://app.example.com',
  phases: [
    ['Recon & Mapping', ['Spider & map all content/endpoints', 'Fingerprint stack & frameworks', 'Discover hidden files/dirs', 'Enumerate parameters & inputs']],
    ['Authentication & Session', ['Test password policy & lockout', 'Test username enumeration', 'Review reset/recovery flow', 'Analyze session cookies & fixation']],
    ['Access Control', ['Test IDOR / object-level access', 'Vertical privilege escalation', 'Horizontal privilege escalation', 'Forced browsing / missing func-level AC']],
    ['Injection & Client', ['Test SQL / NoSQL injection', 'Test reflected & stored XSS', 'Test command injection / SSTI', 'Test SSRF & open redirect']],
    ['API', ['Enumerate API endpoints & methods', 'Test broken object/level authz (BOLA)', 'Test mass assignment & excessive data', 'Validate JWT handling (alg:none, expiry)']],
  ],
  tracks: [
    {
      name: 'Web',
      tools: [
        ['Fingerprint', [['whatweb {T}', 'tech detection'], ['sentinel headers --url {T}', 'security-header grade'], ['sentinel scan {T}', 'ports + exposed paths']]],
        ['Content discovery', [['ffuf -u {T}/FUZZ -w wordlist.txt', 'dir/file fuzzing'], ['gobuster dir -u {T} -w wordlist.txt', 'directory brute'], ['nuclei -u {T}', 'templated vuln checks']]],
        ['Injection', [['sqlmap -u "{T}/item?id=1" --batch', 'SQLi (authorized only)'], ['nikto -h {T}', 'misconfig/known issues']]],
        ['CMS', [['wpscan --url {T} --enumerate vp', 'WordPress vulns']]],
      ],
      techniques: [
        ['SQLi detection', "Start with ' and \" to break context, then boolean (OR 1=1) and time-based (SLEEP) — see Payload Vault."],
        ['XSS contexts', 'Confirm the output context (HTML body, attribute, JS, URL) before choosing a payload.'],
        ['IDOR', 'Swap IDs/UUIDs between accounts; look for predictable or enumerable references.'],
        ['SSRF', 'Try internal/loopback and cloud metadata (169.254.169.254) in URL params.'],
      ],
    },
    {
      name: 'API',
      tools: [
        ['Discovery', [['nuclei -u {T} -t http/exposures', 'exposed API artifacts'], ['ffuf -u {T}/api/FUZZ -w api-words.txt', 'endpoint fuzzing']]],
        ['Auth', [['sentinel jwt <token>', 'decode/inspect JWT'], ['curl -s {T}/api/users/1 -H "Authorization: Bearer <t>"', 'BOLA probe']]],
        ['Fuzzing', [['curl -X PUT {T}/api/users/1 -d \'{"role":"admin"}\'', 'mass-assignment probe (authorized)']]],
      ],
      techniques: [
        ['BOLA (API #1)', 'Most common API bug: object IDs not checked against the caller’s identity.'],
        ['Mass assignment', 'Send extra fields (role, isAdmin) the client UI never sends.'],
        ['Excessive data exposure', 'APIs often return more fields than the UI shows — inspect raw JSON.'],
      ],
    },
  ],
};

export const MOBILE = {
  id: 'mobile-pentest', title: 'Mobile Pentest', icon: '📱',
  kicker: 'APPSEC // ANDROID & iOS',
  desc: 'Test Android and iOS application security. OWASP MASVS-aligned static & dynamic analysis with tooling for authorized app assessments.',
  targetLabel: 'APP PACKAGE / FILE', targetPlaceholder: 'com.example.app  or  app.apk / app.ipa',
  phases: [
    ['Static Analysis', ['Decompile & review source/manifest', 'Check exported components & permissions', 'Search for hardcoded secrets/keys', 'Review third-party SDKs']],
    ['Data Storage', ['Inspect local DBs / shared prefs / plists', 'Check Keychain / Keystore usage', 'Look for sensitive data in logs/cache', 'Check backup inclusion']],
    ['Crypto & Network', ['Review crypto primitives & key handling', 'Test TLS & certificate pinning', 'Intercept traffic (proxy)', 'Check for cleartext endpoints']],
    ['Platform & Dynamic', ['Test deep-link / IPC handling', 'Runtime hooking (Frida/objection)', 'Test root/jailbreak detection bypass', 'Test auth & session at runtime']],
  ],
  tracks: [
    {
      name: 'Android',
      tools: [
        ['Setup', [['adb devices', 'list devices'], ['adb install {T}', 'install APK']]],
        ['Static', [['apktool d {T}', 'decode resources/manifest'], ['jadx -d out {T}', 'decompile to Java'], ['grep -r "password\\|api_key\\|secret" out/', 'hunt secrets']]],
        ['Dynamic', [['frida-ps -U', 'list processes'], ['objection -g {T} explore', 'runtime toolkit'], ['mobsf', 'automated static+dynamic (MobSF)']]],
        ['Storage', [['adb shell run-as {T} ls -R /data/data/{T}', 'app private storage']]],
      ],
      techniques: [
        ['Exported components', 'Activities/Services/Receivers with android:exported=true can be invoked by any app.'],
        ['Cert pinning bypass', 'Use objection `android sslpinning disable` or a Frida pinning script.'],
        ['Insecure storage', 'Check SharedPreferences, SQLite DBs, and external storage for plaintext secrets.'],
      ],
    },
    {
      name: 'iOS',
      tools: [
        ['Setup', [['ideviceinstaller -l', 'list installed apps'], ['frida-ps -U', 'list processes']]],
        ['Static', [['unzip {T} -d app && otool -L app/Payload/*.app/*', 'linked libs'], ['class-dump app', 'ObjC headers']]],
        ['Dynamic', [['objection -g {T} explore', 'runtime toolkit'], ['mobsf', 'MobSF static/dynamic']]],
        ['Storage', [['find /var/mobile/Containers -name "*.sqlite"', 'app databases (jailbroken)']]],
      ],
      techniques: [
        ['Keychain inspection', 'Check items’ accessibility class (e.g. kSecAttrAccessibleAlways is weak).'],
        ['Cert pinning bypass', 'objection `ios sslpinning disable` or SSL Kill Switch on a jailbroken device.'],
        ['Jailbreak detection', 'Often bypassable via objection `ios jailbreak disable` / Frida hooks.'],
      ],
    },
  ],
};

export const CLOUD = {
  id: 'cloud-pentest', title: 'Cloud Pentest', icon: '☁️',
  kicker: 'CLOUD // AWS · AZURE · GCP',
  desc: 'Test cloud servers, access configuration, storage and APIs. Configuration review and enumeration tooling for authorized cloud assessments.',
  targetLabel: 'ACCOUNT / PROJECT / RESOURCE', targetPlaceholder: 'account id, project, or bucket/resource name',
  phases: [
    ['Identity & Access', ['Enumerate users/roles/policies', 'Find over-permissioned principals', 'Check MFA enforcement', 'Review trust/assume-role paths']],
    ['Storage', ['Enumerate buckets/blobs/containers', 'Check public/anonymous access', 'Check encryption at rest', 'Review object ACLs & lifecycle']],
    ['Compute & Network', ['Review security groups / firewall rules', 'Check exposed instances & mgmt ports', 'Test instance metadata (SSRF→creds)', 'Review serverless function perms']],
    ['Logging & Secrets', ['Verify audit logging enabled', 'Check for secrets in env/IaC/repos', 'Review KMS / secret manager access', 'Check retention & alerting']],
  ],
  tracks: [
    {
      name: 'AWS',
      tools: [
        ['Identity', [['aws sts get-caller-identity', 'who am I'], ['aws iam list-users', 'enumerate users'], ['aws iam list-attached-user-policies --user-name X', 'policy review']]],
        ['Storage', [['aws s3 ls', 'list buckets'], ['aws s3 ls s3://{T} --no-sign-request', 'anonymous bucket read']]],
        ['Audit tools', [['scout suite aws', 'multi-service audit (ScoutSuite)'], ['prowler aws', 'CIS benchmark checks'], ['pacu', 'AWS exploitation framework (authorized)']]],
        ['Metadata', [['curl http://169.254.169.254/latest/meta-data/iam/security-credentials/', 'IMDS creds (via SSRF)']]],
      ],
      techniques: [
        ['Public S3 buckets', 'Test anonymous list/get with --no-sign-request; check bucket policy & ACL.'],
        ['IMDS SSRF → creds', 'SSRF to 169.254.169.254 can leak temporary IAM credentials (prefer IMDSv2).'],
        ['Over-permissioned IAM', 'Look for wildcard (*) actions/resources and PassRole paths to escalate.'],
      ],
    },
    {
      name: 'Azure',
      tools: [
        ['Identity', [['az login', 'authenticate'], ['az ad user list', 'enumerate users'], ['az role assignment list --all', 'role assignments']]],
        ['Storage', [['az storage account list', 'list accounts'], ['az storage container list --account-name X', 'containers']]],
        ['Audit tools', [['scout suite azure', 'multi-service audit'], ['prowler azure', 'benchmark checks']]],
      ],
      techniques: [
        ['Public blob containers', 'Containers set to “Blob/Container” allow anonymous read.'],
        ['Managed identity abuse', 'Instance metadata can mint tokens for attached managed identities.'],
        ['Excessive RBAC', 'Owner/Contributor at subscription scope is a common over-grant.'],
      ],
    },
    {
      name: 'GCP',
      tools: [
        ['Identity', [['gcloud auth list', 'active credentials'], ['gcloud projects list', 'projects'], ['gcloud projects get-iam-policy {T}', 'IAM policy']]],
        ['Storage', [['gsutil ls', 'list buckets'], ['gsutil ls gs://{T}', 'list objects']]],
        ['Audit tools', [['scout suite gcp', 'multi-service audit'], ['prowler gcp', 'benchmark checks']]],
      ],
      techniques: [
        ['Public GCS buckets', 'allUsers / allAuthenticatedUsers bindings expose objects.'],
        ['Metadata token theft', 'metadata.google.internal can return service-account tokens.'],
        ['Primitive roles', 'Legacy Owner/Editor roles grant broad, risky access.'],
      ],
    },
  ],
};

export const ALL = [NETWORK, WEBAPP, MOBILE, CLOUD];
