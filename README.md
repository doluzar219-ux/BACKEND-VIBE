# Vibe Shield - Security Code Scanner

A comprehensive full-stack security analysis platform designed to detect vulnerabilities, secrets, and misconfigurations in source code. Vibe Shield combines static analysis (SAST), penetration testing heuristics, and intelligent severity grading to provide actionable security insights.

---

## 📋 Table of Contents

1. [Project Overview](#project-overview)
2. [Features](#features)
3. [Tech Stack](#tech-stack)
4. [Project Structure](#project-structure)
5. [Architecture](#architecture)
6. [Installation & Setup](#installation--setup)
7. [Usage](#usage)
8. [API Endpoints](#api-endpoints)
9. [Security Analysis Rules](#security-analysis-rules)
10. [Penetration Testing Checks](#penetration-testing-checks)
11. [Database Schema](#database-schema)
12. [Key Components](#key-components)
13. [Performance & Privacy](#performance--privacy)

---

## 🎯 Project Overview

**Vibe Shield** is a security-focused code analysis engine that scans source code files for:
- **Vulnerabilities**: XSS, SQL Injection, CSRF, insecure deserialization, etc.
- **Secrets**: API keys, tokens, credentials accidentally embedded in code
- **Misconfigurations**: Missing security headers, weak input validation, inadequate rate limiting
- **Code Quality Issues**: Insecure patterns, deprecated APIs, poor security practices

The platform provides:
- ✅ Real-time scanning with detailed reports
- ✅ Severity-based triaging (Critical, High, Medium, Low)
- ✅ Letter grades (A-F) for overall code security
- ✅ CWE & OWASP mappings for compliance tracking
- ✅ Code remediation examples for each finding
- ✅ Scan history with anonymized summaries
- ✅ Multi-language support (JavaScript, TypeScript, Python, PHP, Ruby, Java, Go, HTML)

---

## ✨ Features

### Scanning Capabilities
- **Regex-based Pattern Detection**: Line-by-line and full-document scanning
- **Multi-Language Support**: JavaScript, TypeScript, Python, PHP, Ruby, Java, Go, HTML, and generic code
- **Automatic Language Detection**: Infers language from file extension or content analysis
- **Smart Secret Masking**: Prevents raw credentials from appearing in reports

### Reporting Features
- **Graded Reports**: Security score (0-100) with letter grades (A-F)
- **Severity Aggregation**: Counts and breakdown by severity level
- **Finding Details**: Line numbers, snippets, CWE/OWASP tags
- **Remediation Guidance**: "Before/After" code examples for each issue
- **Execution Metadata**: Scan duration, file statistics

### Penetration Testing Heuristics
- Content-Security-Policy detection
- HSTS/TLS enforcement verification
- Rate limiting & brute-force protection checks
- Input validation & schema enforcement audits
- SQL injection & parameterized query detection
- Authentication mechanism verification

### User Interface
- **Drag-and-drop File Upload**: Upload files directly to the scanner
- **Inline Code Pasting**: Paste code snippets directly
- **Live Scanning Animation**: Terminal-style scanning feed for user engagement
- **Recent Scans Panel**: View anonymized history of recent analyses
- **Grade Visualization**: Color-coded grade chips and security rings

### Privacy-First Architecture
- **Ephemeral Processing**: Source code is never persisted to disk
- **Anonymized Storage**: Only metadata summaries are stored in the database
- **In-Memory Scanning**: All analysis happens in RAM, discarded after processing
- **No Source Retention**: Raw code is never logged or archived

---

## 🛠️ Tech Stack

### Frontend
| Technology | Version | Purpose |
|-----------|---------|---------|
| **React** | 19.2.6 | UI framework |
| **Next.js** | 16.2.6 | Full-stack React framework |
| **TypeScript** | 5.9.3 | Type-safe development |
| **Tailwind CSS** | 4.1.17 | Utility-first CSS framework |
| **PostCSS** | 8.5.8 | CSS processing |

### Backend
| Technology | Version | Purpose |
|-----------|---------|---------|
| **Node.js** | Latest | JavaScript runtime |
| **Express** | 4.21.2 | Web server & API routing |
| **Multer** | 2.0.0 | File upload handling |
| **CORS** | 2.8.5 | Cross-origin resource sharing |

### Database
| Technology | Version | Purpose |
|-----------|---------|---------|
| **PostgreSQL** | Latest | Primary database |
| **Drizzle ORM** | 0.45.2 | TypeScript ORM |
| **Drizzle Kit** | 0.31.10 | Database migrations & schema |
| **pg** | 8.20.0 | PostgreSQL driver |

### Developer Tools
| Tool | Version | Purpose |
|-----|---------|---------|
| **ESLint** | 9.39.4 | Code linting |
| **TypeScript** | 5.9.3 | Type checking |

---

## 📁 Project Structure

```
protection/
├── app/                              # Next.js app directory
│   ├── api/                          # API route handlers
│   │   ├── health/
│   │   │   └── route.ts              # Health check endpoint
│   │   ├── scan/
│   │   │   └── route.ts              # Code scanning endpoint (POST)
│   │   └── scans/
│   │       └── route.ts              # Scan history endpoint (GET)
│   ├── globals.css                   # Global styles
│   ├── layout.tsx                    # Root layout wrapper
│   └── page.tsx                      # Home page
├── components/                       # React components
│   ├── CICDSection.tsx              # CI/CD integration guide
│   ├── CodeBlock.tsx                # Syntax-highlighted code display
│   ├── Features.tsx                 # Feature showcase
│   ├── FindingCard.tsx              # Individual finding display
│   ├── Footer.tsx                   # Footer component
│   ├── Icons.tsx                    # SVG icon library
│   ├── Nav.tsx                      # Navigation bar
│   ├── Quote.tsx                    # Testimonial/quote
│   ├── Report.tsx                   # Full scan report view
│   ├── Scanner.tsx                  # Scanning UI & animation
│   ├── ScoreRing.tsx                # Circular score visualization
│   ├── UploadZone.tsx               # Drag-and-drop upload area
│   └── VibeShield.tsx               # Main orchestrator component
├── db/                              # Database layer
│   ├── index.ts                     # Database connection
│   └── schema.ts                    # Drizzle schema definition
├── lib/                             # Core logic & utilities
│   ├── cicd.ts                      # CI/CD pipeline integration
│   ├── pentest.ts                   # Penetration testing heuristics
│   ├── rules.ts                     # Security detection rules
│   ├── samples.ts                   # Example code snippets
│   ├── scanner.ts                   # Main scanning engine
│   ├── score.ts                     # Scoring & grading logic
│   └── types.ts                     # TypeScript type definitions
├── vibe-shield/                     # Standalone backend server
│   ├── package.json                 # Backend dependencies
│   └── server.js                    # Express server
├── drizzle.config.json              # Database configuration
├── eslint.config.mjs                # ESLint configuration
├── next.config.ts                   # Next.js configuration
├── postcss.config.mjs               # PostCSS configuration
├── tsconfig.json                    # TypeScript configuration
└── package.json                     # Root dependencies
```

---

## 🏗️ Architecture

### High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      FRONTEND (React + Next.js)                  │
│                                                                   │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐           │
│  │ Upload Zone  │  │ Code Editor  │  │   Scanner    │           │
│  │  (Drag&Drop) │  │  (Paste In)  │  │  (Live Feed) │           │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘           │
│         │                  │                  │                   │
│         └──────────────────┴──────────────────┘                   │
│                            │                                      │
│                    /api/scan (POST)                               │
│                            │                                      │
└────────────────────────────┼──────────────────────────────────────┘
                             │
                    HTTP / Form Data
                             │
┌────────────────────────────┼──────────────────────────────────────┐
│                   BACKEND (Next.js + Node.js)                     │
│                                                                   │
│  POST /api/scan                                                  │
│  ├─ Parse multipart or JSON body                                 │
│  ├─ Detect language (extension or content)                       │
│  └─ Call scanCode()                                              │
│                                                                   │
│  scanCode() ────────────────────────────────────────────┐        │
│  ├─ Load RULES from lib/rules.ts                        │        │
│  ├─ Scan with linePatterns (per-line regex)            │        │
│  ├─ Scan with blockPatterns (multi-line regex)         │        │
│  ├─ Mask secrets (prevent credential exposure)         │        │
│  ├─ Run PenTests (security heuristics)                 │        │
│  ├─ Compute score & grade                              │        │
│  └─ Return ScanResult                                  │        │
│                                                         │        │
│  Persist Summary → PostgreSQL (anonymized only)        │        │
│  ├─ Filename, language, lines of code                  │        │
│  ├─ Score, grade, severity counts                      │        │
│  ├─ NO source code stored                              │        │
│  └─ Timestamp & metadata                               │        │
│                                                         │        │
└─────────────────────────────────────────────────────────┼────────┘
                                                          │
                                              ┌───────────┘
                                              │
                                     ┌────────▼─────────┐
                                     │  PostgreSQL DB   │
                                     │  (Drizzle ORM)   │
                                     │  - scans table   │
                                     └──────────────────┘
```

### Data Flow

1. **Input**: User uploads file or pastes code
2. **Detection**: Automatic language identification
3. **Scanning**: Parallel regex pattern matching
4. **Analysis**: Severity assessment, secret masking, PenTest heuristics
5. **Scoring**: Weighted scoring algorithm → grade assignment
6. **Output**: Full report with findings, remediation, and metadata
7. **Storage**: Anonymized summary persisted to database (source discarded)

---

## 📦 Installation & Setup

### Prerequisites
- Node.js 18+ 
- npm or yarn
- PostgreSQL database (local or remote)

### Step 1: Install Frontend Dependencies

```bash
cd protection
npm install
```

### Step 2: Configure Database

Update `drizzle.config.json` with your PostgreSQL connection:

```json
{
  "dialect": "postgresql",
  "schema": "./db/schema.ts",
  "dbCredentials": {
    "url": "postgresql://postgres:password@localhost:5432/app_db"
  }
}
```

### Step 3: Run Database Migrations

```bash
npx drizzle-kit migrate
```

### Step 4: Set Environment Variables (Optional)

Create `.env.local`:

```env
DATABASE_URL=postgresql://postgres:password@localhost:5432/app_db
NEXT_PUBLIC_API_URL=http://localhost:3000
```

### Step 5: Start the Application

**Development Mode:**
```bash
npm run dev
```

**Production Build:**
```bash
npm run build
npm start
```

### Step 6: Run Backend Server (Optional - Standalone)

If running the standalone `vibe-shield` backend:

```bash
cd vibe-shield
npm install
npm start
```

Server runs on `http://localhost:3000/api/`

---

## 🚀 Usage

### Via Web Interface

1. **Visit** `http://localhost:3000`
2. **Upload** a file (drag & drop or click)
3. **Or** paste code into the editor
4. **View** live scanning animation
5. **Review** detailed report with findings and remediation

### Via API (cURL/Postman)

**Upload File:**
```bash
curl -X POST http://localhost:3000/api/scan \
  -F "file=@/path/to/code.js"
```

**Paste Code:**
```bash
curl -X POST http://localhost:3000/api/scan \
  -H "Content-Type: application/json" \
  -d '{
    "filename": "app.js",
    "code": "const x = userInput; document.write(x);"
  }'
```

**Response:**
```json
{
  "filename": "app.js",
  "language": "javascript",
  "lines": 1,
  "findings": [
    {
      "id": "xss-document-write:1",
      "title": "document.write with untrusted input",
      "severity": "high",
      "line": 1,
      "snippet": "const x = userInput; document.write(x);",
      "remediation": {...}
    }
  ],
  "penTests": [...],
  "score": 42,
  "grade": "D",
  "severityCounts": {
    "critical": 0,
    "high": 1,
    "medium": 0,
    "low": 0
  }
}
```

---

## 🔌 API Endpoints

### POST `/api/scan`
Scans code and returns a detailed security report.

**Content-Type Options:**
- `multipart/form-data` - File upload (field name: "file")
- `application/json` - Inline code

**Request Body (JSON):**
```json
{
  "filename": "script.js",
  "code": "const secretKey = 'sk-123456789';"
}
```

**Response:** `ScanResult` object (200 OK or 400 Bad Request)

---

### GET `/api/scans`
Retrieves recent anonymized scan summaries (history).

**Response:** Array of `ScanSummary[]` (max 12 results)

```json
[
  {
    "id": 42,
    "filename": "app.js",
    "language": "javascript",
    "lines": 250,
    "score": 78,
    "grade": "B",
    "critical": 0,
    "high": 2,
    "medium": 4,
    "low": 1,
    "createdAt": "2026-08-13T10:30:00Z"
  }
]
```

---

### GET `/api/health`
Health check endpoint.

**Response:**
```json
{
  "ok": true
}
```

---

## 🛡️ Security Analysis Rules

### Categories & Detection Patterns

#### 1. **Cross-Site Scripting (XSS)**
- `xss-innerhtml`: `.innerHTML =` assignments
- `xss-document-write`: `document.write()` calls
- `xss-react-dangerously`: React `dangerouslySetInnerHTML`
- `xss-php-echo`: Unescaped PHP `echo` with superglobals

#### 2. **SQL Injection**
- String concatenation in SQL queries
- Unparameterized database operations
- User input directly in WHERE clauses

#### 3. **Authentication & Secrets**
- API keys (AWS, Google, GitHub, Stripe, etc.)
- Bearer tokens and OAuth credentials
- Private encryption keys
- Database passwords & connection strings
- JWT tokens with sensitive claims

#### 4. **CSRF & Session Management**
- Missing CSRF token validation
- Insecure session handling
- Cookie flags misconfiguration

#### 5. **Deserialization**
- Unsafe `pickle` (Python), `unserialize` (PHP)
- Dangerous object instantiation from untrusted input

#### 6. **Insecure Dependencies**
- Known vulnerable library versions
- Deprecated security functions

### Rule Properties

Each rule includes:
- **ID**: Unique identifier (e.g., `xss-innerhtml`)
- **Title**: Human-readable name
- **Category**: Security domain
- **Severity**: critical, high, medium, low
- **Languages**: Applicable programming languages
- **CWE**: Common Weakness Enumeration mapping
- **OWASP**: Top 10 category reference
- **Description**: Vulnerability explanation
- **Impact**: Business/security consequences
- **Patterns**: Regex patterns for detection
- **Remediation**: Before/after code examples

---

## 🔍 Penetration Testing Checks

### Heuristic Checks Performed

1. **Content-Security-Policy (CSP)**
   - Status: PASS if detected, WARN if missing
   - Impact: Medium - XSS mitigation

2. **HSTS / Transport Enforcement**
   - Status: PASS if HSTS header present
   - Impact: Low - SSL stripping prevention

3. **Rate Limiting**
   - Status: PASS if middleware detected
   - Impact: Medium - Brute-force protection

4. **Input Validation**
   - Status: PASS if schema/validation framework found
   - Impact: High - Injection attack prevention

5. **SQL Parameterization**
   - Status: PASS if prepared statements used
   - Impact: High - SQL injection prevention

6. **Authentication Mechanisms**
   - Status: PASS if auth framework detected
   - Impact: High - Session hijacking prevention

### Example PenTest Check Response

```json
{
  "id": "pen-csp",
  "name": "Content-Security-Policy",
  "status": "warn",
  "detail": "No Content-Security-Policy detected. Injected markup and inline scripts would execute without restriction.",
  "severity": "medium"
}
```

---

## 🗄️ Database Schema

### Scans Table

```sql
CREATE TABLE scans (
  id SERIAL PRIMARY KEY,
  filename TEXT NOT NULL,
  language TEXT NOT NULL,
  lines INTEGER NOT NULL,
  score INTEGER NOT NULL,
  grade TEXT NOT NULL,
  critical INTEGER NOT NULL DEFAULT 0,
  high INTEGER NOT NULL DEFAULT 0,
  medium INTEGER NOT NULL DEFAULT 0,
  low INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);
```

**Privacy Note:** Only anonymized metadata is stored. Source code is never persisted.

---

## 🧩 Key Components

### Frontend Components

| Component | Purpose |
|-----------|---------|
| **VibeShield.tsx** | Main orchestrator; manages state & view routing |
| **UploadZone.tsx** | Drag-and-drop file upload UI |
| **Scanner.tsx** | Live scanning animation & terminal-style feed |
| **Report.tsx** | Full report display with findings |
| **FindingCard.tsx** | Individual finding detail card |
| **ScoreRing.tsx** | Circular score visualization (0-100) |
| **CodeBlock.tsx** | Syntax-highlighted code display |
| **Nav.tsx** | Navigation bar |
| **Features.tsx** | Feature showcase section |
| **CICDSection.tsx** | CI/CD integration examples |
| **Footer.tsx** | Footer with links |

### Core Engine Files

| File | Responsibility |
|------|-----------------|
| **scanner.ts** | Main scanning orchestration |
| **rules.ts** | Security detection rules database |
| **score.ts** | Scoring algorithm & grade assignment |
| **pentest.ts** | Penetration testing heuristics |
| **types.ts** | TypeScript type definitions |
| **cicd.ts** | CI/CD pipeline helpers |
| **samples.ts** | Example code snippets |

---

## ⚡ Performance & Privacy

### Performance Characteristics

- **Scanning Speed**: <100ms for typical files (<1000 lines)
- **Max File Size**: 1 MB
- **Concurrent Requests**: Limited by Node.js event loop
- **Database Queries**: Optimized with indexes on `created_at`

### Privacy Guarantees

✅ **No Source Code Logging**: Raw input is never written to disk or logs
✅ **Ephemeral Processing**: Source exists only in memory during request
✅ **Anonymized Storage**: Only metadata summaries persisted
✅ **Secret Masking**: Credentials stripped from UI & exports
✅ **CORS Enabled**: Safe for browser-based requests
✅ **No Telemetry**: No external data transmission

### Scoring Algorithm

```
baseScore = 100
for each finding:
  baseScore -= severityWeight[finding.severity]
  
grade = {
  90-100: A
  80-89:  B
  70-79:  C
  60-69:  D
  0-59:   F
}
```

**Example:**
- 1 critical finding (-30): Score = 70 → Grade C
- 2 high findings (-32): Score = 68 → Grade D
- Clean scan: Score = 100 → Grade A

---

## 🎓 Example Workflow

### Scenario: Scanning a vulnerable Node.js app

**Input Code:**
```javascript
app.post('/comment', (req, res) => {
  const userId = req.query.id;
  const sql = `SELECT * FROM users WHERE id = ${userId}`;
  db.query(sql, (err, result) => {
    res.send(result);
  });
});
```

**Scan Results:**
```json
{
  "findings": [
    {
      "id": "sql-concat:2",
      "title": "SQL Injection via string concatenation",
      "severity": "critical",
      "line": 2,
      "cwe": "CWE-89",
      "owasp": "A03:2021 — Injection"
    }
  ],
  "penTests": [
    {
      "name": "Input validation",
      "status": "warn",
      "detail": "No input validation framework detected"
    }
  ],
  "score": 42,
  "grade": "D"
}
```

---

## 📚 Languages Supported

| Language | Detection Method | Notable Rules |
|----------|------------------|---------------|
| **JavaScript** | .js, .mjs, .cjs, .jsx, regex | XSS, DOM, async |
| **TypeScript** | .ts, .tsx, regex | XSS, types, React |
| **Python** | .py, `def`/`import` regex | SQL injection, pickle |
| **PHP** | .php, `<?php` tag, regex | XSS, SQL injection, superglobals |
| **Ruby** | .rb regex | SQL concatenation, unsafe eval |
| **Java** | .java regex | Deserialization, SQL injection |
| **Go** | .go regex | SQL injection, goroutine safety |
| **HTML** | .html, .htm, tag regex | Inline scripts, event handlers |
| **Generic** | Fallback | Common patterns (best effort) |

---

## 🚦 Getting Started Checklist

- [ ] Install dependencies: `npm install`
- [ ] Configure PostgreSQL connection in `drizzle.config.json`
- [ ] Run migrations: `npx drizzle-kit migrate`
- [ ] Start dev server: `npm run dev`
- [ ] Open `http://localhost:3000`
- [ ] Upload a test file or paste code
- [ ] Review scan results and remediation guidance

---

## 🔗 Related Resources

- **OWASP Top 10**: https://owasp.org/Top10/
- **CWE Database**: https://cwe.mitre.org/
- **SAST Tools**: Various static analysis security testing tools
- **Next.js Docs**: https://nextjs.org/docs
- **Drizzle ORM**: https://orm.drizzle.team/

---

## 📝 License

MIT License - See project for details.

---

## 👥 Contributors & Support

For issues, feature requests, or contributions, please open a GitHub issue or submit a pull request.

---

**Last Updated**: August 13, 2026

---

### Quick Reference: Finding Severity Meanings

- 🔴 **Critical**: Immediate exploitation risk; requires urgent remediation
- 🟠 **High**: High exploitation likelihood; should be addressed before production
- 🟡 **Medium**: Moderate risk; should be fixed in near-term sprints
- 🟢 **Low**: Best practice issue; address if resources available

### Grade Interpretation

- **A**: Excellent security posture (90-100)
- **B**: Good security, minor issues (80-89)
- **C**: Acceptable, moderate concerns (70-79)
- **D**: Concerning, multiple issues (60-69)
- **F**: Critical deficiencies (0-59)
