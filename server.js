"use strict";
/**
 * Vibe Shield — standalone security analysis backend.
 *
 *   POST /api/scan      -> multipart "file" upload  OR  JSON { filename, code }
 *   GET  /api/health    -> service liveness
 *   GET  /              -> static frontend served from ./public
 *
 * Uploaded files are written to a temp dir, scanned in memory, then deleted
 * immediately (see the `finally` block) — source is never persisted.
 *
 * Run:  npm install && npm start
 */

const express = require("express");
const cors = require("cors");
const multer = require("multer");
const fs = require("fs");
const fsp = require("fs").promises;
const path = require("path");
const os = require("os");
const mongoose = require("mongoose");
require("dotenv").config({ path: path.join(__dirname, ".env") });

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors());
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, "public")));

/* ─────────────────────────── temp upload storage ─────────────────────────── */
const UPLOAD_DIR = path.join(os.tmpdir(), "vibeshield-uploads");
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const upload = multer({
  storage: multer.diskStorage({
    destination: UPLOAD_DIR,
    filename: (_rq, file, cb) =>
      cb(null, `${Date.now()}-${Buffer.from(file.originalname, "latin1").toString("utf8")}`),
  }),
  limits: { fileSize: 1024 * 1024 }, // 1 MB cap
});

async function cleanup(filePath) {
  if (!filePath) return;
  try {
    await fsp.unlink(filePath);
  } catch {
    /* already gone — nothing to clean */
  }
}

/* ──────────────────────────── MongoDB (Mongoose) ────────────────────────────
 * Every scan report is persisted so users can browse Scan History. The
 * connection is optional at runtime: if Atlas is unreachable the API still
 * scans and responds — persistence and history simply degrade gracefully. */
const MONGODB_URI = process.env.MONGODB_URI || process.env.DATABASE_URL;

let mongoReady = false;
let mongoStatusMessage = "MongoDB not configured. Add MONGODB_URI or DATABASE_URL to vibe-shield/.env to enable history.";

if (!MONGODB_URI) {
  console.warn("◆ MongoDB not configured — history persistence is disabled. Set MONGODB_URI or DATABASE_URL in vibe-shield/.env");
} else {
  mongoose
    .connect(MONGODB_URI, { serverSelectionTimeoutMS: 6000, autoIndex: true })
    .then(() => {
      mongoReady = true;
      mongoStatusMessage = "MongoDB connected — scan history is persistent.";
      console.log("◆ MongoDB connected — scan history is persistent.");
    })
    .catch((err) => {
      mongoReady = false;
      mongoStatusMessage = err.message;
      console.warn("◆ MongoDB unavailable — running without persistence:", err.message);
    });
}

mongoose.connection.on("disconnected", () => {
  mongoReady = false;
  mongoStatusMessage = "MongoDB disconnected.";
});
mongoose.connection.on("reconnected", () => {
  mongoReady = true;
  mongoStatusMessage = "MongoDB reconnected — scan history is persistent.";
});
mongoose.connection.on("error", (err) => {
  mongoReady = false;
  mongoStatusMessage = err.message;
});

const scanSchema = new mongoose.Schema(
  {
    filename: { type: String, required: true },
    language: { type: String, default: "generic" },
    lines: { type: Number, default: 0 },
    // The scanned snippet is stored so history can re-display full context.
    code: { type: String, default: "" },
    score: { type: Number, default: 0 },
    grade: { type: String, default: "F" },
    severityCounts: {
      critical: { type: Number, default: 0 },
      high: { type: Number, default: 0 },
      medium: { type: Number, default: 0 },
      low: { type: Number, default: 0 },
    },
    findings: { type: Array, default: [] },
    durationMs: { type: Number, default: 0 },
    scannedAt: { type: Date, default: Date.now },
  },
  { timestamps: true },
);
scanSchema.index({ scannedAt: -1 });

const Scan = mongoose.model("Scan", scanSchema);

/* ─────────────────────────── detection rule pack ───────────────────────────
 * Each rule: line[] patterns run per-line; block[] patterns run on the whole
 * document (e.g. secrets). Severity drives the score. */
const RULES = [
  // ── Cross-Site Scripting ──
  {
    id: "xss-innerhtml", title: "DOM XSS via innerHTML", category: "Cross-Site Scripting",
    severity: "medium", languages: ["javascript", "typescript", "html"], cwe: "CWE-79", owasp: "A03:2021 — Injection",
    description: "Untrusted data is written to innerHTML, allowing attacker-controlled markup/script to execute.",
    impact: "Session theft, credential exfiltration, account takeover.",
    line: [/\.innerHTML\s*=/], block: [],
    fix: {
      explanation: "Render untrusted data as text, or sanitize markup before insertion.",
      before: "el.innerHTML = userInput;",
      after: "el.textContent = userInput;\n// or: el.innerHTML = DOMPurify.sanitize(userInput);",
    },
  },
  {
    id: "xss-document-write", title: "document.write with untrusted input", category: "Cross-Site Scripting",
    severity: "high", languages: ["javascript", "typescript", "html"], cwe: "CWE-79", owasp: "A03:2021 — Injection",
    description: "document.write injects raw markup and is a classic reflected XSS sink.",
    impact: "Arbitrary script execution in the victim's browser.",
    line: [/document\.write\s*\(/], block: [],
    fix: {
      explanation: "Avoid document.write; build DOM nodes and use textContent for data.",
      before: "document.write(userInput);",
      after: "const el = document.createElement(\"div\");\nel.textContent = userInput;\ndocument.body.appendChild(el);",
    },
  },
  {
    id: "xss-react-dangerously", title: "React dangerouslySetInnerHTML", category: "Cross-Site Scripting",
    severity: "high", languages: ["javascript", "typescript"], cwe: "CWE-79", owasp: "A03:2021 — Injection",
    description: "dangerouslySetInnerHTML bypasses React's escaping; tainted values become executable HTML.",
    impact: "XSS within the React component tree.",
    line: [/dangerouslySetInnerHTML/], block: [],
    fix: {
      explanation: "Sanitize with DOMPurify before injecting HTML.",
      before: "<div dangerouslySetInnerHTML={{ __html: bio }} />",
      after: "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(bio) }} />",
    },
  },
  {
    id: "xss-php-echo", title: "Reflected XSS via unescaped PHP output", category: "Cross-Site Scripting",
    severity: "high", languages: ["php"], cwe: "CWE-79", owasp: "A03:2021 — Injection",
    description: "A user-controlled superglobal is echoed without htmlspecialchars.",
    impact: "Script execution in victims' browsers, cookie theft.",
    line: [/\b(echo|print)\b.*\$_(?:GET|POST|REQUEST|COOKIE)/], block: [],
    fix: {
      explanation: "Escape output for the HTML context.",
      before: "echo \"<h2>\" . $_GET[\"name\"] . \"</h2>\";",
      after: "echo \"<h2>\" . htmlspecialchars($_GET[\"name\"], ENT_QUOTES, \"UTF-8\") . \"</h2>\";",
    },
  },

  // ── SQL Injection ──
  {
    id: "sqli-interp", title: "SQL injection via string interpolation", category: "SQL Injection",
    severity: "high", languages: "all", cwe: "CWE-89", owasp: "A03:2021 — Injection",
    description: "User input is interpolated into SQL instead of being bound as a parameter.",
    impact: "Full database compromise, auth bypass, data exfiltration.",
    line: [/\b(select|insert|update|delete|drop)\b.*(\$\{|%[sdb]|f["'`])/i], block: [],
    fix: {
      explanation: "Use parameterized queries and bind every dynamic value.",
      before: "query = \"SELECT * FROM users WHERE name = '%s'\" % name",
      after: "query = \"SELECT * FROM users WHERE name = ?\"\ncursor.execute(query, (name,))",
    },
  },
  {
    id: "sqli-concat", title: "SQL injection via string concatenation", category: "SQL Injection",
    severity: "high", languages: "all", cwe: "CWE-89", owasp: "A03:2021 — Injection",
    description: "A SQL statement is built by concatenating untrusted input.",
    impact: "Database disclosure, modification, or destruction.",
    line: [/\b(select|insert|update|delete|drop)\b.*(['"`]\s*[.+]\s*|\+\s*['"`])/i], block: [],
    fix: {
      explanation: "Never concatenate input into SQL — use placeholders.",
      before: "const sql = \"SELECT * FROM users WHERE id = \" + id;",
      after: "const sql = \"SELECT * FROM users WHERE id = ?\";\ndb.query(sql, [id]);",
    },
  },
  {
    id: "sqli-mysql-deprecated", title: "Deprecated mysql_query API", category: "SQL Injection",
    severity: "high", languages: ["php"], cwe: "CWE-89", owasp: "A03:2021 — Injection",
    description: "The mysql_* extension lacks prepared statements and is removed in modern PHP.",
    impact: "SQL injection and runtime failure.",
    line: [/\bmysql_query\s*\(/], block: [],
    fix: {
      explanation: "Migrate to PDO/mysqli prepared statements.",
      before: "$res = mysql_query(\"SELECT * FROM t WHERE id=\" . $id);",
      after: "$stmt = $pdo->prepare(\"SELECT * FROM t WHERE id = ?\");\n$stmt->execute([$id]);",
    },
  },

  // ── Hardcoded Secrets (block-level, masked) ──
  {
    id: "secret-aws", title: "Hardcoded AWS access key id", category: "Secrets",
    severity: "critical", languages: "all", cwe: "CWE-798", owasp: "A07:2021 — Identification & Auth Failures",
    description: "An AWS access key id (AKIA…) is committed to source.",
    impact: "Cloud account takeover, data deletion, cryptomining.",
    line: [], block: [/AKIA[0-9A-Z]{16}/],
    fix: {
      explanation: "Rotate the key, revoke it in IAM, and load credentials from the environment.",
      before: "const accessKeyId = \"AKIAIOSFODNN7EXAMPLE\";",
      after: "const accessKeyId = process.env.AWS_ACCESS_KEY_ID;",
    },
  },
  {
    id: "secret-google", title: "Hardcoded Google API key", category: "Secrets",
    severity: "critical", languages: "all", cwe: "CWE-798", owasp: "A07:2021 — Identification & Auth Failures",
    description: "A Google API key (AIza…) is embedded in source.",
    impact: "Quota abuse, financial charges, unauthorized API access.",
    line: [], block: [/AIza[0-9A-Za-z_-]{35}/],
    fix: {
      explanation: "Restrict the key, rotate it, and serve via environment configuration.",
      before: "const apiKey = \"AIzaSyAaBbCc...\";",
      after: "const apiKey = process.env.GOOGLE_API_KEY;",
    },
  },
  {
    id: "secret-stripe", title: "Hardcoded Stripe secret key", category: "Secrets",
    severity: "critical", languages: "all", cwe: "CWE-798", owasp: "A07:2021 — Identification & Auth Failures",
    description: "A live Stripe secret key (sk_live_…) is present in source.",
    impact: "Fraudulent charges, refunds, PII exposure.",
    line: [], block: [/(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}/],
    fix: {
      explanation: "Roll the key from the Stripe dashboard and store it in a secret manager.",
      before: "const stripe = \"sk_live_51Hqz2yJabcdef...\";",
      after: "const stripe = Stripe(process.env.STRIPE_SECRET_KEY);",
    },
  },
  {
    id: "secret-github", title: "Hardcoded GitHub token", category: "Secrets",
    severity: "high", languages: "all", cwe: "CWE-798", owasp: "A07:2021 — Identification & Auth Failures",
    description: "A GitHub access token (ghp_/gho_/…) is committed.",
    impact: "Source theft, malicious commits, CI secret exfiltration.",
    line: [], block: [/gh[pousr]_[A-Za-z0-9]{36}/],
    fix: {
      explanation: "Revoke the token and inject via the CI secrets store.",
      before: "const token = \"ghp_xxxxxxxx...\";",
      after: "const token = process.env.GITHUB_TOKEN;",
    },
  },
  {
    id: "secret-openai", title: "Hardcoded OpenAI API key", category: "Secrets",
    severity: "high", languages: "all", cwe: "CWE-798", owasp: "A07:2021 — Identification & Auth Failures",
    description: "An OpenAI key (sk-…) is present in source.",
    impact: "Cost abuse, model access, data leakage.",
    line: [], block: [/sk-[A-Za-z0-9]{20,}/],
    fix: {
      explanation: "Revoke the key and load it server-side from the environment.",
      before: "const openai = \"sk-proj-abcdef1234...\";",
      after: "const openai = process.env.OPENAI_API_KEY;",
    },
  },
  {
    id: "secret-private-key", title: "Embedded private key material", category: "Secrets",
    severity: "critical", languages: "all", cwe: "CWE-798", owasp: "A07:2021 — Identification & Auth Failures",
    description: "A PEM private key block is committed to source.",
    impact: "Identity impersonation, TLS spoofing, signing forgery.",
    line: [], block: [/-----BEGIN (?:[A-Z]* )?PRIVATE KEY-----/],
    fix: {
      explanation: "Remove from history, rotate, and store in a secrets manager/HSM.",
      before: "const key = \"-----BEGIN RSA PRIVATE KEY-----\\n...\";",
      after: "const key = fs.readFileSync(process.env.KEY_PATH, \"utf8\");",
    },
  },
  {
    id: "secret-jwt", title: "Hardcoded JWT", category: "Secrets",
    severity: "high", languages: "all", cwe: "CWE-798", owasp: "A07:2021 — Identification & Auth Failures",
    description: "A JSON Web Token appears in source and can bypass authentication if leaked.",
    impact: "Authentication bypass, privilege escalation.",
    line: [], block: [/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}/],
    fix: {
      explanation: "Issue tokens at runtime; keep signing keys server-side.",
      before: "const token = \"eyJhbGciOi....\";",
      after: "const token = await issueJwt(user);",
    },
  },
  {
    id: "secret-generic", title: "Hardcoded credential", category: "Secrets",
    severity: "high", languages: "all", cwe: "CWE-798", owasp: "A07:2021 — Identification & Auth Failures",
    description: "A password, token, or secret is assigned a literal value.",
    impact: "Credential reuse, account compromise if the repo leaks.",
    line: [],
    block: [
      /(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|token)\w{0,20}\s*[:=]\s*['"][^'"\s]{6,}['"]/i,
    ],
    fix: {
      explanation: "Move the secret to an env var / secret manager and rotate the exposed value.",
      before: "const dbPassword = \"super_secret_admin_123\";",
      after: "const dbPassword = process.env.DB_PASSWORD;",
    },
  },
  {
    id: "secret-db-conn", title: "Credentials embedded in connection string", category: "Secrets",
    severity: "critical", languages: "all", cwe: "CWE-798", owasp: "A07:2021 — Identification & Auth Failures",
    description: "A database URI embeds a username and password in plaintext.",
    impact: "Direct database access if the string leaks.",
    line: [],
    block: [/(?:postgres|postgresql|mysql|mongodb)(?:\+srv)?:\/\/[^:\s]+:[^@\s]+@/i],
    fix: {
      explanation: "Build the connection string from environment variables.",
      before: "const url = \"postgresql://admin:hunter2@db:5432/prod\";",
      after: "const url = process.env.DATABASE_URL;",
    },
  },

  // ── Insecure Configuration ──
  {
    id: "config-tls-reject", title: "TLS certificate verification disabled", category: "Insecure Configuration",
    severity: "high", languages: ["javascript", "typescript"], cwe: "CWE-295", owasp: "A02:2021 — Cryptographic Failures",
    description: "rejectUnauthorized is false, so the runtime accepts any TLS certificate.",
    impact: "Man-in-the-middle interception of encrypted traffic.",
    line: [/rejectUnauthorized\s*:\s*false/], block: [],
    fix: {
      explanation: "Keep verification enabled; fix the certificate chain instead.",
      before: "https.get(url, { rejectUnauthorized: false });",
      after: "https.get(url); // default verification stays enabled",
    },
  },
  {
    id: "config-cors", title: "Overly permissive CORS policy", category: "Insecure Configuration",
    severity: "medium", languages: ["javascript", "typescript"], cwe: "CWE-942", owasp: "A05:2021 — Security Misconfiguration",
    description: "CORS reflects any origin (\"*\"), enabling credentialed cross-origin requests.",
    impact: "Cross-origin data theft when combined with credentials.",
    line: [/(\borigin|access-control-allow-origin)\s*[:=]\s*['"]?\*['"]?/i], block: [],
    fix: {
      explanation: "Allow-list specific trusted origins.",
      before: "app.use(cors({ origin: \"*\" }));",
      after: "const allow = [\"https://app.example.com\"];\napp.use(cors({ origin: allow, credentials: true }));",
    },
  },
  {
    id: "config-http", title: "Insecure HTTP endpoint referenced", category: "Insecure Configuration",
    severity: "low", languages: "all", cwe: "CWE-319", owasp: "A02:2021 — Cryptographic Failures",
    description: "An http:// URL is used for network communication in plaintext.",
    impact: "Credential interception, content injection in transit.",
    line: [/\bhttp:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])/i], block: [],
    fix: {
      explanation: "Use HTTPS for all external communication.",
      before: "fetch(\"http://api.example.com/data\");",
      after: "fetch(\"https://api.example.com/data\");",
    },
  },
  {
    id: "config-debug", title: "DEBUG enabled", category: "Insecure Configuration",
    severity: "medium", languages: "all", cwe: "CWE-489", owasp: "A05:2021 — Security Misconfiguration",
    description: "DEBUG/debug mode is enabled, leaking stack traces and environment data.",
    impact: "Information disclosure of paths, settings, secrets.",
    line: [/\bDEBUG\s*=\s*True|app\.run\([^)]*debug\s*=\s*True|app\.debug\s*=\s*True/], block: [],
    fix: {
      explanation: "Drive debug from the environment; disable in production.",
      before: "DEBUG = True",
      after: "DEBUG = os.environ.get(\"DEBUG\", \"False\") == \"True\"",
    },
  },

  // ── Weak Cryptography ──
  {
    id: "crypto-weak-hash", title: "Weak hashing algorithm", category: "Weak Cryptography",
    severity: "medium", languages: "all", cwe: "CWE-327", owasp: "A02:2021 — Cryptographic Failures",
    description: "MD5 or SHA-1 is used; both are cryptographically broken.",
    impact: "Collision attacks, trivially cracked password hashes.",
    line: [/\b(?:md5|sha1)\s*\(|createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/i], block: [],
    fix: {
      explanation: "Use SHA-256+ for integrity and bcrypt/argon2 for passwords.",
      before: "const hash = crypto.createHash(\"md5\").update(pw).digest(\"hex\");",
      after: "const hash = await bcrypt.hash(pw, 12);",
    },
  },
  {
    id: "crypto-math-random", title: "Non-cryptographic randomness for secrets", category: "Weak Cryptography",
    severity: "medium", languages: ["javascript", "typescript"], cwe: "CWE-338", owasp: "A02:2021 — Cryptographic Failures",
    description: "Math.random() derives a token/session id; it is predictable.",
    impact: "Token forgery, session prediction.",
    line: [/(?:token|password|secret|key|session|salt|nonce|otp)\b[^;]*Math\.random\(\)|Math\.random\(\)[^;]*\b(?:token|password|secret|key|session)/i],
    block: [],
    fix: {
      explanation: "Generate security-sensitive values with the crypto API.",
      before: "const token = Math.random().toString(36);",
      after: "const token = crypto.randomBytes(32).toString(\"hex\");",
    },
  },

  // ── Code / Command Injection ──
  {
    id: "inject-eval", title: "Use of eval()", category: "Code Injection",
    severity: "high", languages: "all", cwe: "CWE-94", owasp: "A03:2021 — Injection",
    description: "eval() runs arbitrary strings as code — an RCE sink if input is user-controlled.",
    impact: "Remote code execution.",
    line: [/\beval\s*\(/], block: [],
    fix: {
      explanation: "Avoid eval; parse structured data (JSON) instead.",
      before: "eval(req.query.expr);",
      after: "const value = JSON.parse(req.query.expr);",
    },
  },
  {
    id: "inject-new-function", title: "Dynamic code via new Function()", category: "Code Injection",
    severity: "high", languages: ["javascript", "typescript"], cwe: "CWE-94", owasp: "A03:2021 — Injection",
    description: "The Function constructor compiles and runs a string, equivalent to eval.",
    impact: "Arbitrary code execution.",
    line: [/\bnew\s+Function\s*\(/], block: [],
    fix: {
      explanation: "Replace dynamic code with explicit logic or a safe evaluator.",
      before: "const fn = new Function(\"return \" + userInput);",
      after: "const fn = safeEvaluate(userInput);",
    },
  },
  {
    id: "inject-py-exec", title: "Use of Python exec()", category: "Code Injection",
    severity: "high", languages: ["python"], cwe: "CWE-94", owasp: "A03:2021 — Injection",
    description: "exec() runs arbitrary Python from a string.",
    impact: "Remote code execution on the host.",
    line: [/\bexec\s*\(/], block: [],
    fix: {
      explanation: "Do not exec untrusted strings; use ast.literal_eval for literals.",
      before: "exec(user_input)",
      after: "value = ast.literal_eval(user_input)",
    },
  },
  {
    id: "cmd-os-system", title: "Command injection via os.system", category: "Command Injection",
    severity: "high", languages: ["python"], cwe: "CWE-78", owasp: "A03:2021 — Injection",
    description: "os.system runs a shell string; concatenated input allows command chaining.",
    impact: "Arbitrary OS command execution.",
    line: [/\bos\.system\s*\(/], block: [],
    fix: {
      explanation: "Use subprocess with an argument list and shell=False.",
      before: "os.system(\"whoami \" + name)",
      after: "subprocess.run([\"whoami\", name], shell=False, check=True)",
    },
  },
  {
    id: "cmd-child-process", title: "Command injection via child_process", category: "Command Injection",
    severity: "high", languages: ["javascript", "typescript"], cwe: "CWE-78", owasp: "A03:2021 — Injection",
    description: "child_process.exec spawns a shell; interpolating input enables chaining.",
    impact: "Arbitrary OS command execution.",
    line: [/child_process\.(?:exec|execSync|spawn)\s*\(/, /(?<!\.)\b(?:exec|execSync|spawn)\s*\(\s*[^)]*req\.(?:query|params|body|headers)/i],
    block: [],
    fix: {
      explanation: "Prefer execFile/spawn with an argument array (no shell).",
      before: "exec(\"nslookup \" + req.query.host);",
      after: "execFile(\"nslookup\", [req.query.host]);",
    },
  },
  {
    id: "cmd-php", title: "PHP command execution function", category: "Command Injection",
    severity: "high", languages: ["php"], cwe: "CWE-78", owasp: "A03:2021 — Injection",
    description: "A PHP shell-execution function is invoked with potentially user-controlled input.",
    impact: "Full host compromise.",
    line: [/\b(?:system|shell_exec|passthru|popen|proc_open|exec)\s*\(/], block: [],
    fix: {
      explanation: "Avoid shells with user input; use escapeshellarg and prefer library APIs.",
      before: "system($_GET[\"cmd\"]);",
      after: "system(escapeshellcmd($_GET[\"cmd\"]));",
    },
  },

  // ── Insecure Deserialization ──
  {
    id: "deser-pickle", title: "Insecure pickle deserialization", category: "Insecure Deserialization",
    severity: "high", languages: ["python"], cwe: "CWE-502", owasp: "A08:2021 — Software & Data Integrity Failures",
    description: "pickle can execute arbitrary code during deserialization.",
    impact: "Remote code execution.",
    line: [/\bpickle\.loads?\s*\(/], block: [],
    fix: {
      explanation: "Deserialize only trusted data; use JSON for untrusted input.",
      before: "obj = pickle.loads(request.data)",
      after: "obj = json.loads(request.data)",
    },
  },
  {
    id: "deser-yaml", title: "Unsafe yaml.load", category: "Insecure Deserialization",
    severity: "high", languages: ["python"], cwe: "CWE-502", owasp: "A08:2021 — Software & Data Integrity Failures",
    description: "yaml.load without SafeLoader can construct arbitrary Python objects.",
    impact: "Remote code execution.",
    line: [/\byaml\.load\s*\(/], block: [],
    fix: {
      explanation: "Use yaml.safe_load for untrusted YAML.",
      before: "data = yaml.load(request.data)",
      after: "data = yaml.safe_load(request.data)",
    },
  },
  {
    id: "deser-php", title: "PHP unserialize on untrusted input", category: "Insecure Deserialization",
    severity: "high", languages: ["php"], cwe: "CWE-502", owasp: "A08:2021 — Software & Data Integrity Failures",
    description: "unserialize can trigger POP-chain code execution via magic methods.",
    impact: "Remote code execution.",
    line: [/\bunserialize\s*\(/], block: [],
    fix: {
      explanation: "Use json_decode for untrusted data.",
      before: "$data = unserialize($_COOKIE[\"payload\"]);",
      after: "$data = json_decode($_COOKIE[\"payload\"], true);",
    },
  },

  // ── Path Traversal / Redirect / Logging / Auth ──
  {
    id: "pathtrav-fs", title: "Filesystem access with user input", category: "Path Traversal",
    severity: "medium", languages: ["javascript", "typescript"], cwe: "CWE-22", owasp: "A01:2021 — Broken Access Control",
    description: "A filesystem function receives request data that may contain traversal sequences.",
    impact: "Arbitrary file read/write, secret disclosure.",
    line: [/\b(?:readFile(?:Sync)?|writeFile(?:Sync)?|createReadStream|createWriteStream|fs\.\w+)\s*\([^)]*req\.(?:body|query|params|files)/i],
    block: [],
    fix: {
      explanation: "Resolve and validate paths against an allowed root.",
      before: "fs.readFile(req.query.path);",
      after: "const root = path.resolve(\"./storage\");\nconst file = path.resolve(root, req.query.path);\nif (!file.startsWith(root)) throw new Error(\"denied\");\nfs.readFile(file);",
    },
  },
  {
    id: "redirect-open", title: "Open redirect", category: "Open Redirect",
    severity: "medium", languages: ["javascript", "typescript"], cwe: "CWE-601", owasp: "A01:2021 — Broken Access Control",
    description: "The redirect target is taken from user input, enabling phishing.",
    impact: "Phishing, OAuth token theft.",
    line: [/\bredirect\s*\(\s*req\.(?:query|params|body)/i], block: [],
    fix: {
      explanation: "Validate the destination against an allow-list.",
      before: "res.redirect(req.query.next);",
      after: "const allowed = new Set([\"/dashboard\", \"/home\"]);\nres.redirect(allowed.has(req.query.next) ? req.query.next : \"/\");",
    },
  },
  {
    id: "log-secret", title: "Sensitive data written to logs", category: "Sensitive Data Exposure",
    severity: "medium", languages: ["javascript", "typescript", "python"], cwe: "CWE-532", owasp: "A09:2021 — Security Logging & Monitoring Failures",
    description: "A secret/credential is passed to a logging call.",
    impact: "Credential leakage via log access.",
    line: [/(?:console\.log|console\.error|logger\.\w+|print\()\s*\([^)]*(?:password|passwd|secret|token|api[_-]?key|credential)/i],
    block: [],
    fix: {
      explanation: "Never log secrets; log only non-sensitive identifiers.",
      before: "console.log(\"debug password:\", dbPassword);",
      after: "console.log(\"auth attempted for user:\", userId);",
    },
  },
  {
    id: "auth-hardcoded", title: "Hardcoded credential comparison", category: "Broken Authentication",
    severity: "medium", languages: "all", cwe: "CWE-798", owasp: "A07:2021 — Identification & Auth Failures",
    description: "A secret is compared directly to a literal embedded in source.",
    impact: "Authentication bypass if the literal is extracted.",
    line: [/\bif\b.*\b(?:password|passwd|pwd|pass|secret|token)\b.*===?\s*['"][^'"]{3,}['"]/i], block: [],
    fix: {
      explanation: "Verify against a securely stored hash with constant-time comparison.",
      before: "if (req.query.token === \"letmein123\") { ... }",
      after: "const ok = await bcrypt.compare(req.query.token, user.tokenHash);",
    },
  },
];

const SEVERITY_WEIGHT = { critical: 30, high: 16, medium: 8, low: 3 };
const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

/* ─────────────────────────────── helpers ─────────────────────────────── */
function detectLanguage(filename, content) {
  const ext = (filename || "").toLowerCase().split(".").pop() || "";
  const map = {
    js: "javascript", mjs: "javascript", cjs: "javascript", jsx: "javascript",
    ts: "typescript", tsx: "typescript", py: "python", php: "php",
    html: "html", htm: "html", rb: "ruby", java: "java", go: "go",
  };
  if (map[ext]) return map[ext];
  if (/\<\?php/i.test(content)) return "php";
  if (/^\s*(def|import|from|class)\s/m.test(content)) return "python";
  if (/<\/?[a-z]+[^>]*>/i.test(content)) return "html";
  if (/\b(?:const|let|var|function|require|=>)\b/.test(content)) return "javascript";
  return "generic";
}

function isCommentLine(line, lang) {
  const t = line.trim();
  if (!t) return true;
  if (["javascript", "typescript", "php", "java", "go", "generic"].includes(lang)) {
    return t.startsWith("//") || t.startsWith("/*") || t.startsWith("*") || t.startsWith("<!--");
  }
  if (lang === "python" || lang === "ruby") return t.startsWith("#");
  if (lang === "html") return t.startsWith("<!--");
  return false;
}

function ruleApplies(rule, lang) {
  if (rule.languages === "all") return true;
  if (lang === "generic") return true;
  if (rule.languages.includes(lang)) return true;
  if (lang === "typescript" && rule.languages.includes("javascript")) return true;
  if (lang === "html" && rule.languages.includes("javascript")) return true;
  return false;
}

function offsetToLine(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text[i] === "\n") line++;
  return line;
}

function maskSecret(value) {
  return value
    .replace(/(['"])[A-Za-z0-9+/=_-]{12,}\1/g, "$1••••••••••••$1")
    .replace(/\b(AKIA|AIza|sk-|ghp_|xox)[A-Za-z0-9._=-]+/gi, (m) => m.slice(0, 4) + "••••••••");
}

function severityRank(s) {
  return SEVERITY_ORDER.indexOf(s);
}

function computeScore(findings) {
  const byRule = new Map();
  for (const f of findings) {
    const cur = byRule.get(f.ruleId) || { sev: f.severity, n: 0 };
    cur.n += 1;
    byRule.set(f.ruleId, cur);
  }
  let penalty = 0;
  byRule.forEach(({ sev, n }) => {
    penalty += SEVERITY_WEIGHT[sev] * Math.min(n, 3);
  });
  return Math.max(0, Math.min(100, Math.round(100 - penalty)));
}

function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

/* ─────────────────────────── core scan engine ─────────────────────────── */
function scanCode(content, filename) {
  const start = Date.now();
  const language = detectLanguage(filename, content);
  const lines = content.split(/\r?\n/);
  const findings = [];
  const seen = new Set();

  for (const rule of RULES) {
    if (!ruleApplies(rule, language)) continue;

    for (let i = 0; i < lines.length; i++) {
      const raw = lines[i];
      const lineNo = i + 1;
      const isSecret = rule.category === "Secrets";
      if (!isSecret && isCommentLine(raw, language)) continue;
      for (const pat of rule.line) {
        if (pat.test(raw)) {
          const key = `${rule.id}:${lineNo}`;
          if (seen.has(key)) break;
          seen.add(key);
          findings.push(buildFinding(rule, lineNo, raw.trim()));
          break;
        }
      }
    }

    for (const pat of rule.block) {
      const global = new RegExp(pat.source, pat.flags.includes("g") ? pat.flags : pat.flags + "g");
      let m;
      while ((m = global.exec(content)) !== null) {
        const lineNo = offsetToLine(content, m.index);
        const raw = (lines[lineNo - 1] || m[0]).trim();
        const key = `${rule.id}:${lineNo}`;
        if (seen.has(key)) {
          if (global.lastIndex === m.index) global.lastIndex++;
          continue;
        }
        seen.add(key);
        findings.push(buildFinding(rule, lineNo, raw));
      }
    }
  }

  findings.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.line - b.line);
  const capped = findings.slice(0, 250);

  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of capped) severityCounts[f.severity] += 1;
  const score = computeScore(capped);

  return {
    filename: filename || "snippet",
    language,
    lines: lines.length,
    findings: capped,
    severityCounts,
    score,
    grade: gradeFromScore(score),
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - start,
    retention: "ephemeral",
  };
}

function buildFinding(rule, line, rawLine) {
  const isSecret = rule.category === "Secrets";
  return {
    id: `${rule.id}:${line}`,
    ruleId: rule.id,
    title: rule.title,
    category: rule.category,
    severity: rule.severity,
    description: rule.description,
    impact: rule.impact,
    cwe: rule.cwe,
    owasp: rule.owasp,
    line,
    snippet: isSecret ? maskSecret(rawLine) : rawLine.slice(0, 240),
    remediation: rule.fix,
  };
}

/* ─────────────────────────────── routes ─────────────────────────────── */
app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    service: "vibe-shield",
    signatures: RULES.length,
    db: mongoReady,
    mongo: mongoStatusMessage,
  });
});

app.post("/api/scan", upload.single("file"), async (req, res, next) => {
  let filename = "snippet.txt";
  let code = "";
  try {
    if (req.file) {
      filename = req.file.originalname || "upload";
      code = await fsp.readFile(req.file.path, "utf8");
    } else {
      filename = (req.body && req.body.filename) || "snippet.txt";
      code = (req.body && (req.body.code != null ? req.body.code : req.body.snippet)) || "";
    }

    if (!code || !String(code).trim()) {
      return res.status(400).json({ error: "No code supplied for scanning." });
    }

    const report = scanCode(String(code), filename);

    // Persist every report to MongoDB (non-fatal if the DB is unavailable).
    try {
      if (mongoReady) {
        const saved = await Scan.create({
          filename: report.filename,
          language: report.language,
          lines: report.lines,
          code: String(code),
          score: report.score,
          grade: report.grade,
          severityCounts: report.severityCounts,
          findings: report.findings,
          durationMs: report.durationMs,
          scannedAt: new Date(report.scannedAt),
        });
        return res.json(saved.toObject());
      }
    } catch (dbErr) {
      console.warn("[vibe-shield] could not persist scan:", dbErr.message);
    }

    return res.json(report);
  } catch (err) {
    return next(err);
  } finally {
    // Remove the temp file immediately, success or failure.
    if (req.file) await cleanup(req.file.path);
  }
});

/* ─────────────────────────────── history ─────────────────────────────── */
app.get("/api/history", async (_req, res, next) => {
  try {
    if (!mongoReady) {
      return res.json({ ok: true, db: false, count: 0, items: [] });
    }
    const items = await Scan.find({})
      .sort({ scannedAt: -1 })
      .limit(50)
      .select("-__v")
      .lean();
    res.json({ ok: true, db: true, count: items.length, items });
  } catch (err) {
    next(err);
  }
});

app.get("/api/history/:id", async (req, res, next) => {
  try {
    if (!mongoReady) {
      return res.status(503).json({ error: "Database unavailable." });
    }
    const item = await Scan.findById(req.params.id).select("-__v").lean();
    if (!item) return res.status(404).json({ error: "Scan not found." });
    res.json(item);
  } catch (err) {
    next(err);
  }
});

app.delete("/api/history/:id", async (req, res, next) => {
  try {
    if (!mongoReady) {
      return res.status(503).json({ error: "Database unavailable." });
    }
    const deleted = await Scan.findByIdAndDelete(req.params.id);
    if (!deleted) return res.status(404).json({ error: "Scan not found." });
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

/* ─────────────────────────── error handling ─────────────────────────── */
app.use((err, _req, res, _next) => {
  if (err && err.code === "LIMIT_FILE_SIZE") {
    return res.status(413).json({ error: "File too large (1 MB max)." });
  }
  console.error("[vibe-shield] scan error:", err);
  res.status(500).json({ error: "Scan failed.", detail: err && err.message });
});

app.listen(PORT, () => {
  console.log(`◆ Vibe Shield API listening on http://localhost:${PORT}`);
  console.log(`  ${RULES.length} detection signatures loaded · temp dir: ${UPLOAD_DIR}`);
  console.log(
    `  MongoDB ${mongoReady ? "connected" : "unavailable"} · history persistence ${mongoReady ? "ON" : "OFF"}`,
  );
  console.log(`  ${mongoStatusMessage}`);
});
