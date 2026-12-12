import { lineAt } from '../lex';
import type { AnalyzedFile, Rule, RuleHit } from '../types';
import { dedupe, matchAll } from './util';

const MISCONFIG = { id: 'OWASP A05:2021', label: 'Security Misconfiguration' };

const isDockerfile = (p: string) => /(?:^|\/)(?:Dockerfile|Containerfile)(?:\.[\w-]+)?$|\.dockerfile$/i.test(p);
const isCompose = (p: string) => /(?:^|\/)(?:docker-)?compose(?:\.[\w-]+)?\.ya?ml$/i.test(p);
const isWorkflow = (p: string) => /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(p);
const isK8s = (f: AnalyzedFile) => /\.ya?ml$/i.test(f.path) && /^\s*apiVersion\s*:/m.test(f.code) && /^\s*kind\s*:/m.test(f.code);
const isNginx = (p: string) => /nginx[^/]*\.conf$|(?:^|\/)nginx\/.+\.conf$|(?:^|\/)(?:sites-(?:available|enabled)|conf\.d)\/|(?:^|\/)(?:default|site)\.conf$/i.test(p);

const DB_PORTS: Record<string, string> = { '5432': 'PostgreSQL', '3306': 'MySQL', '27017': 'MongoDB', '6379': 'Redis', '9200': 'Elasticsearch', '1433': 'SQL Server', '5984': 'CouchDB', '11211': 'Memcached', '9042': 'Cassandra' };
const ADMIN_PORTS: Record<string, string> = { '22': 'SSH', '3389': 'RDP', ...DB_PORTS };
const WEAK_PASSWORD = /^(?:password|passw0rd|postgres|root|admin|example|changeme|change_me|secret|test|pass|mysql|mongo|redis|default|123456|12345678|qwerty|letmein)$/i;

/** Brace block starting at the `{` at or after `from`. */
function blockAt(text: string, from: number): string {
  const open = text.indexOf('{', from);
  if (open < 0) return '';
  let depth = 0;
  for (let i = open; i < text.length && i < open + 20000; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}' && --depth === 0) return text.slice(open, i + 1);
  }
  return text.slice(open, open + 20000);
}

export const infraRule: Rule = {
  id: 'LL-INFRA-012',
  name: 'Infrastructure and CI/CD misconfiguration',
  summary: 'Dockerfiles, Docker Compose, Kubernetes manifests, Terraform, GitHub Actions workflows and nginx config: containers running as root or privileged, databases exposed to the internet, public storage buckets, open firewall rules, workflow script injection, piping remote scripts into a shell and default passwords.',
  appliesTo: ['config', 'iac'],
  kinds: {
    'container-root': {
      title: 'Container runs as root',
      why: 'This Dockerfile never switches to a non-root user, so the app runs as root inside the container. If the app is compromised, the attacker gets root in the container, which makes escaping to the host or other containers much easier.',
      attackScenario: ['An attacker finds a code execution or file-write bug in the app.', 'Because the process is root, they can modify anything in the container and use kernel or runtime weaknesses to reach the host.', 'Other services and secrets on the host are exposed.'],
      fix: ['Create an unprivileged user and add `USER <name>` (or a numeric UID) before the CMD/ENTRYPOINT.', 'Make sure files the app writes to are owned by that user.', 'Many official images already provide one (node images have `node`).'],
      secureBehaviour: 'The container process runs as a non-root UID.',
      test: 'Run `docker run --rm <image> id -u` in CI and assert it is not 0.',
      verifyHint: 'Check whether the orchestrator overrides the user (Kubernetes securityContext.runAsNonRoot / runAsUser).',
      references: [{ id: 'CWE-250', label: 'Execution with Unnecessary Privileges' }, MISCONFIG],
    },
    'container-privileged': {
      title: 'Container runs privileged or shares host namespaces',
      why: 'privileged mode, host networking/PID, the Docker socket or running as UID 0 with privilege escalation give the container near-full control of the host machine.',
      attackScenario: ['An attacker gains code execution inside the container through an app bug.', 'The privileged setting lets them access host devices, the Docker socket or host processes.', 'They take over the host and every other container on it.'],
      fix: ['Remove privileged: true, hostNetwork/hostPID/hostIPC and Docker socket mounts unless absolutely required.', 'Set runAsNonRoot: true, allowPrivilegeEscalation: false and drop all capabilities, adding back only what is needed.'],
      secureBehaviour: 'Containers run unprivileged with no host namespaces or Docker socket access.',
      test: 'Add a policy check (kube-linter, checkov, conftest or hadolint/docker-compose lint) in CI that rejects privileged containers.',
      verifyHint: 'Some infrastructure agents legitimately need this; application containers almost never do.',
      references: [{ id: 'CWE-250', label: 'Execution with Unnecessary Privileges' }, MISCONFIG],
    },
    'image-unpinned': {
      title: 'Base image not pinned',
      why: 'The image uses the latest tag or no tag, so each build can pull a different image, including a broken or compromised one.',
      attackScenario: ['The upstream image tag is updated with a vulnerable or malicious version.', 'Your next build silently picks it up.', 'Production now runs code nobody reviewed.'],
      fix: ['Pin a specific version tag, ideally with a digest (image:1.2.3@sha256:...).', 'Update it deliberately (e.g. with Dependabot or Renovate).'],
      secureBehaviour: 'Builds always use the exact reviewed base image.',
      test: 'Add hadolint (rule DL3007) to CI.',
      verifyHint: 'Low impact on its own; mainly a reproducibility and supply-chain concern.',
      references: [{ id: 'CWE-1357', label: 'Reliance on Insufficiently Trustworthy Component' }],
    },
    'remote-script': {
      title: 'Remote script piped straight into a shell',
      why: 'A script is downloaded and executed in one step without checking its integrity. Whoever controls that URL (or can tamper with the download) controls your build machine or image.',
      attackScenario: ['The remote server or domain is compromised, or the download is tampered with.', 'The modified script runs with the build\'s permissions.', 'It can steal CI secrets or plant a backdoor in the image.'],
      fix: ['Download to a file, verify a pinned checksum or signature, then run it.', 'Prefer the OS package manager or a pinned release artifact.'],
      secureBehaviour: 'Every downloaded script or binary is integrity-checked before it runs.',
      test: 'Add a CI lint that rejects `curl | sh` patterns.',
      verifyHint: 'Check whether the URL is an official installer over https and whether a checksum is verified elsewhere.',
      references: [{ id: 'CWE-494', label: 'Download of Code Without Integrity Check' }],
    },
    'db-port-exposed': {
      title: 'Database port published on all interfaces',
      why: 'The database (or cache) port is mapped to the host on every network interface. On a server with a public IP this puts the database directly on the internet, where bots scan for it within minutes.',
      attackScenario: ['A bot scans the server\'s public IP and finds the database port open.', 'It tries default or weak credentials, or known database exploits.', 'Data is stolen, deleted or held for ransom.'],
      fix: ['Remove the ports mapping and let services talk over the internal Compose network.', 'If you need local access, bind to localhost: "127.0.0.1:5432:5432".'],
      secureBehaviour: 'The database is only reachable from the app containers (or localhost), never from the internet.',
      test: 'From another machine, check that the port is closed (e.g. with your cloud firewall rules or a port check against your own server).',
      verifyHint: 'Fine on a developer laptop; risky if this compose file is used on a server.',
      references: [{ id: 'CWE-668', label: 'Exposure of Resource to Wrong Sphere' }, MISCONFIG],
    },
    'default-credentials': {
      title: 'Default or weak password in infrastructure config',
      why: 'A database or service password is set to a well-known default value. These are the first values attackers try.',
      attackScenario: ['An attacker reaches the service (exposed port, internal pivot).', 'They log in with the default password.', 'They read or modify all data in it.'],
      fix: ['Generate a strong random password and inject it from a secret store or an untracked .env file (${POSTGRES_PASSWORD}).', 'Rotate the password anywhere this config was deployed.'],
      secureBehaviour: 'Service passwords are long, random, unique and not committed.',
      test: 'Add a secret scanner / config check in CI that rejects default passwords.',
      verifyHint: 'Acceptable only for throwaway local development; make sure this file is not used in any deployed environment.',
      references: [{ id: 'CWE-1392', label: 'Use of Default Credentials' }],
    },
    'public-bucket': {
      title: 'Storage bucket can be made public',
      why: 'This Terraform config grants public read/write access to a storage bucket or disables the public-access block. Anything stored there (uploads, backups, exports) can be listed or downloaded by anyone.',
      attackScenario: ['Attackers enumerate bucket names (often derived from the app name).', 'They list and download the files.', 'User uploads, backups or exports are leaked.'],
      fix: ['Keep buckets private, enable the public access block (all four settings true).', 'Serve public assets through a CDN with origin access control, and share private files with short-lived signed URLs.'],
      secureBehaviour: 'Buckets are private by default; individual objects are shared only with signed URLs.',
      test: 'Run checkov / tfsec / trivy config in CI.',
      verifyHint: 'Intentional for a static website bucket that only holds public assets.',
      references: [{ id: 'CWE-732', label: 'Incorrect Permission Assignment for Critical Resource' }, MISCONFIG],
    },
    'open-ingress': {
      title: 'Firewall rule open to the whole internet',
      why: 'A security group / firewall rule allows 0.0.0.0/0 (anyone) to reach an administrative or database port, or all ports.',
      attackScenario: ['Internet-wide scanners find the open port.', 'They brute-force credentials or use known exploits against SSH, RDP or the database.', 'The server or database is compromised.'],
      fix: ['Restrict the source to your own IP ranges, a VPN or a bastion host.', 'Keep databases in private subnets reachable only from the app.'],
      secureBehaviour: 'Only HTTP/HTTPS on the load balancer is reachable from the internet.',
      test: 'Run checkov / tfsec / trivy config in CI.',
      verifyHint: 'Check whether this rule is attached to a resource with a public IP.',
      references: [{ id: 'CWE-284', label: 'Improper Access Control' }, MISCONFIG],
    },
    'db-public': {
      title: 'Managed database is publicly accessible',
      why: 'The database instance is given a public endpoint, so it can be reached from the internet (subject only to its firewall rules and password).',
      attackScenario: ['Scanners find the public endpoint.', 'Weak or leaked credentials are tried.', 'All data in the database is exposed.'],
      fix: ['Set publicly_accessible = false and place the database in private subnets.', 'Connect through the app, a bastion or a VPN.'],
      secureBehaviour: 'The database has no public endpoint.',
      test: 'Run checkov / tfsec in CI.',
      verifyHint: 'Check the attached security groups; still not recommended for production.',
      references: [{ id: 'CWE-668', label: 'Exposure of Resource to Wrong Sphere' }, MISCONFIG],
    },
    'storage-unencrypted': {
      title: 'Storage encryption disabled',
      why: 'Encryption at rest is explicitly turned off for this database, disk or bucket.',
      attackScenario: ['Backups, snapshots or disks are copied or shared by mistake.', 'Their contents can be read directly.', 'Sensitive data leaks.'],
      fix: ['Enable encryption at rest (storage_encrypted = true / encrypted = true, KMS key).'],
      secureBehaviour: 'All storage holding application data is encrypted at rest.',
      test: 'Run checkov / tfsec in CI.',
      verifyHint: 'Some providers encrypt by default regardless; check the provider documentation.',
      references: [{ id: 'CWE-311', label: 'Missing Encryption of Sensitive Data' }],
    },
    'workflow-injection': {
      title: 'GitHub Actions workflow injection',
      why: 'A run step inserts attacker-controllable event data (issue or PR title, body, branch name, comment) directly into a shell script. Anyone who can open an issue or PR can run commands in your CI with its secrets.',
      attackScenario: ['An attacker opens an issue or PR whose title contains shell syntax.', 'The workflow inserts it into the script and the shell runs it.', 'The attacker reads repository secrets or pushes code.'],
      fix: ['Pass the value through an environment variable (env: TITLE: ${{ github.event.issue.title }}) and use "$TITLE" in the script.', 'Never expand ${{ github.event.* }} inside run:.'],
      secureBehaviour: 'Untrusted event data is only ever passed as environment variables or action inputs, never spliced into script text.',
      test: 'Run actionlint or zizmor in CI.',
      verifyHint: 'Values like github.event.pull_request.number are safe; free text and branch names are not.',
      references: [{ id: 'CWE-78', label: 'OS Command Injection' }, { id: 'OWASP A08:2021', label: 'Software and Data Integrity Failures' }],
    },
    'workflow-prt-checkout': {
      title: 'pull_request_target workflow runs code from the pull request',
      why: 'pull_request_target workflows run with repository secrets and a write token. Checking out and running the PR\'s code in that context lets any external contributor run code with those secrets.',
      attackScenario: ['An attacker opens a PR from a fork that changes a build script.', 'The workflow checks out the PR head and runs it with secrets available.', 'Secrets are exfiltrated or the repository is modified.'],
      fix: ['Use the pull_request trigger for building/testing untrusted code.', 'If pull_request_target is required, do not check out the PR head, or run it in a separate job with no secrets and read-only permissions.'],
      secureBehaviour: 'Untrusted PR code never runs in a job that has secrets or write permissions.',
      test: 'Run actionlint or zizmor in CI.',
      verifyHint: 'Check whether the checked-out code is executed (install, build, tests) later in the job.',
      references: [{ id: 'CWE-829', label: 'Inclusion of Functionality from Untrusted Control Sphere' }, { id: 'OWASP A08:2021', label: 'Software and Data Integrity Failures' }],
    },
    'workflow-permissions': {
      title: 'Workflow token has broad write permissions',
      why: 'permissions: write-all gives every step in the workflow write access to the repository, packages and more. A compromised step or action can push code or releases.',
      attackScenario: ['A third-party action or dependency used in the workflow is compromised.', 'It uses the write token.', 'Malicious code is pushed to the repository or released.'],
      fix: ['Set permissions: contents: read at the top level and grant specific write scopes only to jobs that need them.'],
      secureBehaviour: 'The workflow token has the minimum permissions each job needs.',
      test: 'Run actionlint or zizmor in CI.',
      verifyHint: 'Check which jobs actually need write access.',
      references: [{ id: 'CWE-250', label: 'Execution with Unnecessary Privileges' }],
    },
    'action-unpinned': {
      title: 'Third-party GitHub Action not pinned to a commit',
      why: 'A third-party action is referenced by a branch or tag, which its owner (or an attacker who takes over the repository) can move to different code at any time. This happened in real supply-chain incidents.',
      attackScenario: ['The action\'s tag is repointed to malicious code.', 'Your next workflow run executes it with your secrets.', 'Secrets are leaked.'],
      fix: ['Pin third-party actions to a full commit SHA (uses: owner/action@<40-char sha> # v1.2.3) and update them with Dependabot.'],
      secureBehaviour: 'Third-party actions are pinned to reviewed commits.',
      test: 'Run zizmor or a pinning check in CI.',
      verifyHint: 'Lower risk for actions from GitHub (actions/*) and well-known verified publishers.',
      references: [{ id: 'CWE-829', label: 'Inclusion of Functionality from Untrusted Control Sphere' }],
    },
    'k8s-secret-manifest': {
      title: 'Kubernetes Secret committed as a manifest',
      why: 'Kubernetes Secret values are only base64-encoded, not encrypted. Committing them puts the credentials in the repository for anyone with read access.',
      attackScenario: ['Someone with repository access (or a leaked clone) reads the manifest.', 'They base64-decode the values.', 'They use the credentials against your services.'],
      fix: ['Remove the values from the repository and rotate them.', 'Use Sealed Secrets, SOPS, External Secrets or your cloud secret manager.'],
      secureBehaviour: 'No secret values are stored in the repository, encoded or not.',
      test: 'Add a secret scanner (gitleaks) to CI.',
      verifyHint: 'Ignore if the values are placeholders.',
      references: [{ id: 'CWE-312', label: 'Cleartext Storage of Sensitive Information' }],
    },
    'nginx-autoindex': {
      title: 'Directory listing enabled',
      why: 'autoindex on lets anyone browse the file listing of this location, which often exposes backups, uploads or config files that were never meant to be linked.',
      attackScenario: ['An attacker opens the directory URL.', 'They see every file in it.', 'They download backups, logs or other sensitive files.'],
      fix: ['Set autoindex off (the default) and only serve the files you intend to.'],
      secureBehaviour: 'Directory URLs return 403/404 instead of a listing.',
      test: 'Request the directory URL and assert no listing is returned.',
      verifyHint: 'Intentional for public download mirrors.',
      references: [{ id: 'CWE-548', label: 'Exposure of Information Through Directory Listing' }],
    },
  },

  run(file: AnalyzedFile): RuleHit[] {
    const hits: RuleHit[] = [];
    const code = file.code;
    const p = file.path;
    const at = (i: number) => lineAt(file, i);
    const push = (i: number, h: Omit<RuleHit, 'line'>) => hits.push({ ...h, line: at(i) });

    // Remote script piped into a shell (Dockerfile, CI, shell-like config)
    if (file.kind === 'config' || file.kind === 'iac')
      for (const m of matchAll(/\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\b(?:iwr|Invoke-WebRequest)\b[^\n|]*\|\s*iex\b/gi, code))
        push(m.index, { kind: 'remote-script', severity: 'medium', confidence: 'high', detail: 'A downloaded script is executed directly without an integrity check.' });

    if (isDockerfile(p)) {
      const froms = [...matchAll(/^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/gim, code)];
      const stages = new Set(froms.map((f) => f[2]?.toLowerCase()).filter(Boolean));
      for (const m of froms) {
        const img = m[1];
        if (/^scratch$/i.test(img) || /\$\{?\w/.test(img) || /@sha256:/.test(img) || stages.has(img.toLowerCase())) continue;
        const name = img.split('/').pop()!;
        if (!name.includes(':') || /:latest$/i.test(name))
          push(m.index, { kind: 'image-unpinned', severity: 'low', confidence: 'high', detail: `Base image "${img}" ${name.includes(':') ? 'uses the latest tag' : 'has no tag (defaults to latest)'}.` });
      }
      const users = [...matchAll(/^\s*USER\s+(\S+)/gim, code)];
      const last = users[users.length - 1];
      const lastFrom = froms[froms.length - 1];
      if (lastFrom && (!last || last.index < lastFrom.index))
        push(lastFrom.index, { kind: 'container-root', severity: 'medium', confidence: 'medium', detail: 'The final image stage has no USER instruction, so it runs as root unless the base image sets a non-root user.' });
      else if (last && /^(?:root|0)(?::|$)/.test(last[1]))
        push(last.index, { kind: 'container-root', severity: 'medium', confidence: 'high', detail: 'The final USER instruction switches to root.' });
    }

    if (isCompose(p)) {
      for (const m of matchAll(/^\s*-\s*["']?(?:(\d{1,3}(?:\.\d{1,3}){3}):)?(\d+):(\d+)(?:\/tcp)?["']?\s*$/gm, code)) {
        const [, ip, , container] = m;
        const svc = DB_PORTS[container];
        if (!svc || (ip && ip !== '0.0.0.0')) continue;
        push(m.index, { kind: 'db-port-exposed', severity: 'medium', confidence: 'medium', detail: `${svc} port ${container} is published on all host interfaces.` });
      }
      for (const m of matchAll(/^\s*privileged\s*:\s*true\b|^\s*network_mode\s*:\s*["']?host\b|^\s*pid\s*:\s*["']?host\b|\/var\/run\/docker\.sock/gm, code))
        push(m.index, { kind: 'container-privileged', severity: 'high', confidence: 'high', detail: `${m[0].trim()} gives the container control over the host.` });
      for (const m of matchAll(/^\s*-?\s*["']?(\w*(?:PASSWORD|PASS|PWD|SECRET)\w*)["']?\s*[:=]\s*["']?([^\s"'#]+)["']?\s*$/gim, code)) {
        if (WEAK_PASSWORD.test(m[2]))
          push(m.index, { kind: 'default-credentials', severity: 'medium', confidence: 'high', detail: `${m[1]} is set to a common default value.` });
      }
    }

    if (isK8s(file)) {
      for (const m of matchAll(/^\s*(?:privileged\s*:\s*true|allowPrivilegeEscalation\s*:\s*true|host(?:Network|PID|IPC)\s*:\s*true|runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false)/gm, code))
        push(m.index, { kind: 'container-privileged', severity: 'high', confidence: 'high', detail: `${m[0].trim()} weakens container isolation.` });
      for (const m of matchAll(/^kind\s*:\s*Secret\s*$/gm, code)) {
        const doc = code.slice(m.index).split(/^---\s*$/m)[0];
        if (/^\s*(?:data|stringData)\s*:\s*\n\s+\w[\w.-]*\s*:\s*["']?[^\s"'$<{][^\s"']{5,}/m.test(doc))
          push(m.index, { kind: 'k8s-secret-manifest', severity: 'high', confidence: 'medium', detail: 'A Kubernetes Secret with values is committed in this manifest.' });
      }
    }

    if (isWorkflow(p)) {
      for (const m of matchAll(/\$\{\{\s*(github\.event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages)\b[\w.[\]*]*\.(?:title|body|message|name|label|ref|email|page_name)|github\.head_ref)\s*\}\}/g, code)) {
        const before = code.slice(Math.max(0, m.index - 4000), m.index);
        const keys = [...before.matchAll(/^\s*(?:-\s*)?([\w-]+)\s*:/gm)];
        const key = keys[keys.length - 1]?.[1];
        if (key !== 'run' && key !== 'script') continue;
        push(m.index, { kind: 'workflow-injection', severity: 'high', confidence: 'high', detail: `${m[1]} is expanded directly inside a run script.` });
      }
      if (/^\s*pull_request_target\s*:|on\s*:\s*\[?[^\n]*\bpull_request_target\b/m.test(code))
        for (const m of matchAll(/ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}|ref\s*:\s*refs\/pull\/|github\.head_ref/g, code))
          push(m.index, { kind: 'workflow-prt-checkout', severity: 'critical', confidence: 'medium', detail: 'This pull_request_target workflow checks out the pull request\'s own code.' });
      for (const m of matchAll(/^\s*permissions\s*:\s*write-all\b/gm, code))
        push(m.index, { kind: 'workflow-permissions', severity: 'medium', confidence: 'high', detail: 'The workflow grants write-all permissions.' });
      for (const m of matchAll(/^\s*(?:-\s*)?uses\s*:\s*["']?([\w.-]+\/[\w./-]+)@([\w.-]+)["']?/gm, code)) {
        const [, action, ref] = m;
        if (/^(?:actions|github|docker|aws-actions|azure|google-github-actions|hashicorp)\//.test(action) || /^[0-9a-f]{40}$/.test(ref)) continue;
        push(m.index, { kind: 'action-unpinned', severity: 'low', confidence: 'high', detail: `${action}@${ref} is referenced by a movable tag or branch.`, groupKey: `unpinned-actions:${p}` });
      }
    }

    if (isNginx(p)) for (const m of matchAll(/^\s*autoindex\s+on\s*;/gm, code)) push(m.index, { kind: 'nginx-autoindex', severity: 'medium', confidence: 'high', detail: 'Directory listing is enabled.' });

    if (file.kind === 'iac') {
      for (const m of matchAll(/\bacl\s*=\s*"(public-read(?:-write)?|authenticated-read)"/g, code))
        push(m.index, { kind: 'public-bucket', severity: m[1] === 'public-read-write' ? 'critical' : 'high', confidence: 'high', detail: `The bucket ACL is "${m[1]}".` });
      for (const m of matchAll(/\b(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*false\b/g, code))
        push(m.index, { kind: 'public-bucket', severity: 'high', confidence: 'medium', detail: `${m[0]} disables part of the S3 public access block.`, groupKey: `pab:${p}` });
      for (const m of matchAll(/\b(?:allUsers|allAuthenticatedUsers)\b/g, code))
        push(m.index, { kind: 'public-bucket', severity: 'high', confidence: 'medium', detail: `${m[0]} is granted access to a Google Cloud resource.` });
      for (const m of matchAll(/\bpublicly_accessible\s*=\s*true\b/g, code)) push(m.index, { kind: 'db-public', severity: 'high', confidence: 'high', detail: 'The database instance is publicly accessible.' });
      for (const m of matchAll(/\b(?:storage_encrypted|encrypted|enable_encryption)\s*=\s*false\b/g, code))
        push(m.index, { kind: 'storage-unencrypted', severity: 'medium', confidence: 'high', detail: `${m[0]} turns encryption at rest off.` });
      // Security group ingress rules / GCP firewall / Azure NSG open to the world
      for (const m of matchAll(/\bingress\s*\{|resource\s+"(?:aws_security_group_rule|aws_vpc_security_group_ingress_rule|google_compute_firewall|azurerm_network_security_rule)"\s+"[^"]*"\s*\{/g, code)) {
        const block = blockAt(code, m.index);
        if (/type\s*=\s*"egress"|direction\s*=\s*"(?:EGRESS|Outbound)"/i.test(block)) continue;
        if (!/"0\.0\.0\.0\/0"|"::\/0"|source_address_prefix\s*=\s*"(?:\*|Internet|0\.0\.0\.0\/0)"/.test(block)) continue;
        const from = block.match(/from_port\s*=\s*(\d+)/)?.[1];
        const to = block.match(/to_port\s*=\s*(\d+)/)?.[1];
        const portsList = [...(block.match(/ports\s*=\s*\[([^\]]*)\]/)?.[1] ?? '').matchAll(/"(\d+)(?:-(\d+))?"/g)].map((x) => [x[1], x[2] ?? x[1]]);
        const azure = block.match(/destination_port_range\s*=\s*"([^"]+)"/)?.[1];
        const ranges: [number, number][] = [];
        if (from !== undefined) ranges.push([+from, +(to ?? from)]);
        for (const [a, b] of portsList) ranges.push([+a, +b]);
        if (azure) ranges.push(azure === '*' ? [0, 65535] : [+azure.split('-')[0], +(azure.split('-')[1] ?? azure)]);
        const allPorts = /protocol\s*=\s*"(?:-1|all|\*)"/.test(block) && !from && !portsList.length && !azure ? true : ranges.some(([a, b]) => b - a >= 1000 || (a === 0 && b === 0 && /protocol\s*=\s*"-1"/.test(block)));
        const exposed = Object.entries(ADMIN_PORTS).filter(([port]) => ranges.some(([a, b]) => +port >= a && +port <= b)).map(([port, name]) => `${name} (${port})`);
        if (allPorts || exposed.length)
          push(m.index, { kind: 'open-ingress', severity: 'high', confidence: 'medium', detail: `Ingress from anywhere (0.0.0.0/0) to ${allPorts ? 'all or a wide range of ports' : exposed.join(', ')}.` });
      }
    }
    return dedupe(hits);
  },
};
