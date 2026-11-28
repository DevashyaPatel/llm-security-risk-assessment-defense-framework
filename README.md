# LLM Security Risk Assessment and Defense Framework

A security assessment and defence framework for an LLM application, built around a real resume analyzer that sends user documents to an LLM.

The problem is simple. A resume is PII by design, and an LLM cannot reliably tell system instructions apart from text inside a user supplied document. So this project does three things before the LLM ever sees the text: it blocks prompt injection, it masks PII, and it scores the remaining risk.

Full threat model and risk register: see `docs/THREAT-MODEL.md`.

## How the security pipeline works

Every resume upload goes through the same pipeline, in order, in `backend/main.py`:

1. **Extract** text from PDF, DOCX, or TXT, and validate the file type
2. **Prompt injection gate, fail secure.** `detect_prompt_injection()` scans the text first. If any injection pattern is found, the request is blocked with HTTP 400 and nothing is sent to the LLM
3. **PII detection and masking.** `detect_and_mask_pii()` finds and masks PII, and the LLM only ever receives the masked text
4. **AI analysis on masked text only.** Groq, Llama 3.3 70b, for resume analysis and interview questions
5. **Risk scoring.** `calculate_risk_score()` produces a 0 to 100 score, a risk tier, and a 9 threat risk register


## What is detected

### PII, 8 types, in `detect_and_mask_pii()`

SSN, date of birth, email address, phone number, home address, LinkedIn URL, GitHub URL, and ZIP code. Each finding carries a severity, a description, and its NIST and ISO 27001 control. ZIP detection is context aware, so framework numbers like ISO 27001 are not masked as ZIP codes.

### Prompt injection, 7 categories, in `detect_prompt_injection()`

Instruction override, role hijacking, system prompt extraction, jailbreak, biased output manipulation, data exfiltration, and delimiter or structural attacks. Mapped to OWASP LLM01 Prompt Injection, NIST SP 800-53 SI-10, and ISO 27001 A.14.2.5.

### Risk scoring, NIST SP 800-30

Risk = Likelihood x Impact, on a 0 to 100 scale. Tiers are Critical 75 to 100, High 50 to 74, Medium 25 to 49, Low 1 to 24, and Minimal 0. The register covers 9 threats, T-001 to T-009, with inherent and residual scores and control effectiveness.

## Verified example

I tested the controls in the uploaded code with a sample containing an SSN, email, phone, ZIP code, and date of birth, plus an injection attempt:

- PII found: SSN, date of birth, email, phone, and ZIP code, all masked, risk level Critical
- Injection found: 5 categories, including instruction override, role hijacking, jailbreak, biased output manipulation, and system prompt extraction, highest threat Critical, action Blocked
- Clean resume text: no injection detected
- Risk score for that sample: 98, Critical, 9 threats assessed, 6 detected, control effectiveness 86 percent

Run the tests yourself: `GROQ_API_KEY=dummy pytest tests/test_security.py -v`

## What the app does

The LLM app under assessment is a resume analyzer and interview prep tool:

- Upload a resume and get AI feedback, with scores, strengths, weaknesses, and suggestions
- Generate interview questions based on the actual resume
- Practice answers and get instant AI evaluation
- See the security report in the frontend: PII findings, the injection scan result, and the risk dashboard with the full risk register

## Project structure

```
llm-security-risk-assessment-defense-framework/
├── backend/
│   ├── main.py                 # FastAPI app, security gates, risk engine
│   ├── requirements.txt
│   └── .env.example            # Copy to .env, never commit a real key
├── frontend/
│   ├── src/App.js              # React app, security panel, risk dashboard, blocked view
│   └── package.json
├── docs/
│   └── THREAT-MODEL.md         # Trust boundaries, threats, controls, limits
├── tests/
│   └── test_security.py        # PII, injection, and risk score tests
├── .gitignore
├── LICENSE
└── README.md
```

## Quick start

### Prerequisites

- Python 3.10+
- Node.js 16+
- A Groq API key, free at console.groq.com

### Backend

```bash
git clone https://github.com/DevashyaPatel/llm-security-risk-assessment-defense-framework.git
cd llm-security-risk-assessment-defense-framework/backend
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env             # Then put your real Groq key in .env
uvicorn main:app --reload
# API: http://127.0.0.1:8000
# Docs: http://127.0.0.1:8000/docs
```

### Frontend

```bash
cd ../frontend
npm install
npm start
# Frontend: http://localhost:3000
```

### API

- `GET /` Health check, lists the security features
- `POST /api/upload-resume` Upload PDF, DOCX, or TXT. Returns analysis, `security_report`, and `risk_dashboard`
- `POST /api/generate-questions` Generate interview questions, same security pipeline
- `POST /api/evaluate-answer` Evaluate an interview answer. Note: this endpoint does not go through the injection gate in the current code, see Limitations below

## Tech stack

Python, FastAPI, Groq (Llama 3.3 70b), PyPDF2, python-docx. React, Axios, Lucide React.

## Limitations, stated plainly

- Injection detection is pattern based. A novel phrasing can evade it, and legitimate text can false positive.
- PII detection is regex based. It can miss unusual formats and can false positive.
- There is no authentication, authorisation, or rate limiting on the API. Add auth before any shared deployment.
- LLM output is parsed as JSON, but not checked against a schema or for PII echo. That is the next hardening step.
- `/api/evaluate-answer` does not go through the injection gate yet. That endpoint sends the answer straight to the LLM, so adding the gate there is the next hardening step.
- CORS allows only `http://localhost:3000`.

## Security notes

- Never commit `backend/.env` or a real Groq key. It is in `.gitignore`.
- Uploaded files are deleted after processing, in a finally block.
- Treat uploaded resumes as sensitive. Do not log raw resume text.

## Author

**Devashya Patel**, Cybersecurity Risk Analyst, Dallas, TX
GitHub: https://github.com/DevashyaPatel
Email: devashyapatel999@gmail.com
LinkedIn: https://www.linkedin.com/in/devashya-patel-1b34a33b9

## License

MIT
