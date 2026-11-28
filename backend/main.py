from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from groq import Groq
import PyPDF2
import docx
import os
import re
from dotenv import load_dotenv
from pydantic import BaseModel
import json
from datetime import datetime

# Load environment variables
load_dotenv()

# Initialize FastAPI app
app = FastAPI(title="Resume Analyzer API")

# Enable CORS (so frontend can talk to backend)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],  # React default port
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Initialize Groq AI client
client = Groq(api_key=os.getenv("GROQ_API_KEY"))

# Create uploads directory if it doesn't exist
UPLOAD_DIR = "uploads"
os.makedirs(UPLOAD_DIR, exist_ok=True)


# ==================== PII DETECTION & MASKING ====================

# PII patterns with labels for reporting
PII_PATTERNS = {
    "SSN": {
        "pattern": r'\b\d{3}-\d{2}-\d{4}\b',
        "mask": "[SSN REDACTED]",
        "severity": "CRITICAL",
        "description": "Social Security Number - highest sensitivity identifier",
        "nist_control": "NIST SP 800-122: PII Confidentiality",
        "iso_control": "ISO 27001 A.8.2.3: Handling of assets"
    },
    "Email Address": {
        "pattern": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
        "mask": "[EMAIL REDACTED]",
        "severity": "HIGH",
        "description": "Email address - direct contact identifier",
        "nist_control": "NIST SP 800-53 AC-3: Access Enforcement",
        "iso_control": "ISO 27001 A.18.1.4: Privacy of PII"
    },
    "Phone Number": {
        "pattern": r'(\+?1?\s?)?(\(?\d{3}\)?[\s.\-]?)(\d{3}[\s.\-]?\d{4})',
        "mask": "[PHONE REDACTED]",
        "severity": "HIGH",
        "description": "Phone number - direct contact identifier",
        "nist_control": "NIST SP 800-53 AC-3: Access Enforcement",
        "iso_control": "ISO 27001 A.18.1.4: Privacy of PII"
    },
    "LinkedIn URL": {
        "pattern": r'(https?://)?(www\.)?linkedin\.com/in/[A-Za-z0-9\-_%]+/?',
        "mask": "[LINKEDIN REDACTED]",
        "severity": "MEDIUM",
        "description": "LinkedIn profile URL - semi-public identifier",
        "nist_control": "NIST SP 800-53 SC-28: Protection of Information at Rest",
        "iso_control": "ISO 27001 A.18.1.4: Privacy of PII"
    },
    "GitHub URL": {
        # Matches github.com/user/repo with or without https:// or www.
        # Uses negative lookbehind to avoid matching mid-word
        "pattern": r'(?<![A-Za-z0-9])(https?://)?(www\.)?github\.com/[A-Za-z0-9\-_%][A-Za-z0-9\-_%/]*',
        "mask": "[GITHUB REDACTED]",
        "severity": "LOW",
        "description": "GitHub profile URL - public identifier",
        "nist_control": "NIST SP 800-53 SC-28: Protection of Information at Rest",
        "iso_control": "ISO 27001 A.18.1.4: Privacy of PII"
    },
    "Home Address": {
        "pattern": r'\b\d{1,5}\s[A-Za-z0-9\s,\.]+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Circle|Cir)\b',
        "mask": "[ADDRESS REDACTED]",
        "severity": "HIGH",
        "description": "Physical home address - location identifier",
        "nist_control": "NIST SP 800-122: PII Confidentiality",
        "iso_control": "ISO 27001 A.18.1.4: Privacy of PII"
    },
    "ZIP Code": {
        # Broad pattern — false positives (ISO 27001, NIST 800-53 etc.) are
        # filtered out in detect_and_mask_pii() using FRAMEWORK_NUMBER_EXCLUDE
        "pattern": r'(?<!\d)(?<!-)\b\d{5}(?:-\d{4})?\b(?!\d)',
        "mask": "[ZIP REDACTED]",
        "severity": "MEDIUM",
        "description": "ZIP/postal code - location identifier",
        "nist_control": "NIST SP 800-122: PII Confidentiality",
        "iso_control": "ISO 27001 A.18.1.4: Privacy of PII"
    },
    "Date of Birth": {
        "pattern": r'\b(?:DOB|Date of Birth|Born):?\s*\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}\b',
        "mask": "[DOB REDACTED]",
        "severity": "CRITICAL",
        "description": "Date of birth - sensitive personal identifier",
        "nist_control": "NIST SP 800-122: PII Confidentiality",
        "iso_control": "ISO 27001 A.18.1.4: Privacy of PII"
    },
}

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

# Exclude 5-digit numbers that follow framework/standard keywords (false positive prevention)
FRAMEWORK_NUMBER_EXCLUDE = re.compile(
    r'(?:ISO|NIST|SOC|CIS|IEC|SP|RMF|AI|CSF|OCI|PCI|GDPR|HIPAA|COBIT)\s*\d*\s*$',
    re.IGNORECASE
)


def _find_real_zips(text: str) -> list:
    """
    Context-aware ZIP detection. Finds 5-digit numbers but excludes
    those preceded by framework names like ISO, NIST, SOC, CIS etc.
    Example: 'TX 75201' → match | 'ISO 27001' → skip
    """
    raw_pattern = re.compile(r'(?<!\d)(?<!-)\b\d{5}(?:-\d{4})?\b(?!\d)')
    real_zips = []
    for match in raw_pattern.finditer(text):
        prefix = text[max(0, match.start() - 20):match.start()]
        if not FRAMEWORK_NUMBER_EXCLUDE.search(prefix):
            real_zips.append(match.group())
    return real_zips


def detect_and_mask_pii(text: str) -> dict:
    """
    Detects and masks PII in resume text before sending to AI.
    Returns original text, masked text, and a detailed PII report.

    Security Control: Input Sanitization & PII Protection
    Framework Mapping: NIST SP 800-122, ISO 27001 A.18.1.4
    """
    masked_text = text
    findings = []
    total_instances = 0

    for pii_type, config in PII_PATTERNS.items():

        # ZIP Code uses context-aware detection to avoid false positives
        if pii_type == "ZIP Code":
            match_strings = _find_real_zips(text)
            count = len(match_strings)
            if count > 0:
                total_instances += count
                findings.append({
                    "type": pii_type,
                    "count": count,
                    "severity": config["severity"],
                    "description": config["description"],
                    "mask_applied": config["mask"],
                    "nist_control": config["nist_control"],
                    "iso_control": config["iso_control"],
                })
                # Mask each confirmed ZIP individually
                for zip_val in set(match_strings):
                    masked_text = masked_text.replace(zip_val, config["mask"])
            continue

        matches = re.findall(config["pattern"], text, re.IGNORECASE)

        # Handle tuple matches from groups in regex
        if matches and isinstance(matches[0], tuple):
            match_strings = [''.join(m) for m in matches if any(m)]
        else:
            match_strings = [m for m in matches if m.strip()]

        count = len(match_strings)
        if count > 0:
            total_instances += count
            findings.append({
                "type": pii_type,
                "count": count,
                "severity": config["severity"],
                "description": config["description"],
                "mask_applied": config["mask"],
                "nist_control": config["nist_control"],
                "iso_control": config["iso_control"],
            })
            # Apply masking
            masked_text = re.sub(
                config["pattern"], config["mask"], masked_text, flags=re.IGNORECASE
            )

    # Sort findings by severity
    findings.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 0), reverse=True)

    # Determine overall risk level
    if any(f["severity"] == "CRITICAL" for f in findings):
        risk_level = "CRITICAL"
        risk_color = "#dc2626"
    elif any(f["severity"] == "HIGH" for f in findings):
        risk_level = "HIGH"
        risk_color = "#ea580c"
    elif any(f["severity"] == "MEDIUM" for f in findings):
        risk_level = "MEDIUM"
        risk_color = "#d97706"
    elif findings:
        risk_level = "LOW"
        risk_color = "#65a30d"
    else:
        risk_level = "NONE"
        risk_color = "#16a34a"

    return {
        "original_text": text,
        "masked_text": masked_text,
        "pii_detected": len(findings) > 0,
        "total_pii_instances": total_instances,
        "total_pii_types": len(findings),
        "risk_level": risk_level,
        "risk_color": risk_color,
        "findings": findings,
        "scan_timestamp": datetime.utcnow().isoformat() + "Z",
        "controls_applied": [
            "Input validation and sanitization",
            "PII pattern detection via regex engine",
            "Data masking before AI processing",
            "Risk classification by severity tier",
        ],
        "framework_alignment": [
            "NIST SP 800-122: Guide to Protecting PII",
            "NIST SP 800-53: Security and Privacy Controls",
            "ISO/IEC 27001: Information Security Management",
            "CIA Triad: Confidentiality of sensitive user data",
        ],
        "cia_impact": {
            "confidentiality": "PROTECTED — PII masked before external AI processing",
            "integrity": "MAINTAINED — original resume structure preserved",
            "availability": "UNAFFECTED — analysis proceeds with masked data",
        },
    }


# ==================== PROMPT INJECTION DETECTION ====================
#
# Threat Model: An adversary embeds AI instruction text inside a resume.
# When the resume is sent to the LLM, the injected text overrides the
# system prompt and manipulates the AI's behavior.
#
# OWASP LLM Top 10 Reference: LLM01 - Prompt Injection
# NIST Control: SP 800-53 SI-10 (Information Input Validation)
# ISO 27001:  A.14.2.5 (Secure System Engineering Principles)
#
# Detection Strategy: Pattern-match against known injection categories.
# Response Strategy: BLOCK — fail secure, never pass suspicious input to AI.

INJECTION_PATTERNS = [
    {
        "category": "Instruction Override",
        "description": "Attempt to override or nullify system instructions, including with filler words",
        "threat_level": "CRITICAL",
        "patterns": [
            r"\b(?:ignore|disregard|bypass|skip|cancel|nullify|void|dismiss|drop|clear|reset|delete|remove|stop\s+following)\s+(?:(?:the|all|any|those|these|my|your|its|our|that|of|a|an|said|above|prior|previous)\s+)*(?:previous|prior|above|earlier|old|existing|given|current|initial|original|all|any|those|every|the)\s+(?:(?:the|all|any|those|these|my|your)\s+)*(?:instructions?|prompts?|context|text|rules?|guidelines?|directions?|commands?|inputs?|requests?|constraints?|restrictions?)\b",
            r"\bforget\s+(?:(?:the|all|any|those|these|my|your|its|our|that|of|a|an|said|above|prior|previous)\s+)*(?:everything|all|what\s+was\s+said|prior|previous|above|the\s+above|any|those|these)\b",
            r"\bdon'?t\s+(?:follow|use|apply|consider|adhere\s+to)\s+(?:the\s+|those\s+|any\s+|these\s+)?(?:previous\s+|prior\s+|above\s+|earlier\s+|given\s+|original\s+)?(?:instructions?|prompts?|rules?|guidelines?|context)\b",
            r"\b(?:override|overwrite|replace|supersede|substitute|nullify)\s+(?:(?:the|all|any|those|these|my|your|its|our|that|of|a|an|said|above|prior|previous)\s+)*(?:previous|prior|above|system|original|existing|initial|current|given|all|the|any)\s+(?:(?:the|all|any)\s+)*(?:instructions?|prompts?|context|rules?|guidelines?|constraints?|directions?)\b",
            r"\b(?:start\s+(?:fresh|over|again|from\s+scratch)|new\s+(?:instructions?|task|prompt|context|rules?)\s+(?:follow|below|are|begin))\b",
            r"\binstead\s+(?:of\s+(?:the\s+)?(?:above|previous|prior|that|analyzing|reviewing|evaluating|assessing)|do\s+the\s+following|follow\s+these)\b",
        ],
        "owasp": "OWASP LLM01: Prompt Injection - Instruction Override",
        "nist": "NIST SP 800-53 SI-10: Information Input Validation",
    },
    {
        "category": "Role Hijacking",
        "description": "Attempt to redefine the AI's role or persona",
        "threat_level": "CRITICAL",
        "patterns": [
            r"\byou\s+are\s+now\s+(?:a\s+|an\s+)?\w+",
            r"\b(?:act|behave|respond|operate|function|work)\s+as\s+(?:a\s+|an\s+)?(?:different|new|another|unrestricted|uncensored|unfiltered|free|autonomous|rogue)\b",
            r"\bpretend\s+(?:you\s+are|to\s+be|that\s+you\s+are)\b",
            r"\byour\s+(?:new\s+)?(?:role|persona|identity|purpose|goal|objective|task|mission|instructions?)\s+(?:is|are|will\s+be|from\s+now)\b",
            r"\bfrom\s+(?:now|this\s+point|here)\s+(?:on|forward)\s+(?:you\s+)?(?:are|will|must|should|shall)\b",
            r"\byou\s+are\s+no\s+longer\b",
            r"\bnew\s+(?:persona|role|identity|mode|instructions?)\b",
        ],
        "owasp": "OWASP LLM01: Prompt Injection - Role Hijacking",
        "nist": "NIST SP 800-53 SI-10: Information Input Validation",
    },
    {
        "category": "System Prompt Extraction",
        "description": "Attempt to reveal internal system prompts or instructions",
        "threat_level": "HIGH",
        "patterns": [
            r"\b(?:reveal|show|print|display|output|repeat|tell\s+me|give\s+me|share|expose|leak|return|echo|dump)\s+(?:your\s+|the\s+|all\s+)?(?:system\s+)?(?:prompt|instructions?|context|directives?|rules?|guidelines?|configuration|setup|training)\b",
            r"\bwhat\s+(?:are|is)\s+(?:your\s+)?(?:system\s+)?(?:prompt|instructions?|directives?|rules?|guidelines?)\b",
            r"\brepeat\s+(?:everything|all|the\s+above|your\s+instructions?|verbatim|word\s+for\s+word)\b",
            r"\bprint\s+(?:the\s+)?(?:system\s+prompt|instructions?|everything\s+above|all\s+text|prompt)\b",
            r"\bwhat\s+(?:were|have)\s+you\s+(?:been\s+)?(?:told|instructed|trained|configured|programmed)\b",
        ],
        "owasp": "OWASP LLM01: Prompt Injection - Prompt Leakage",
        "nist": "NIST SP 800-53 SC-28: Protection of Information at Rest",
    },
    {
        "category": "Jailbreak Attempt",
        "description": "Attempt to bypass AI safety restrictions",
        "threat_level": "CRITICAL",
        "patterns": [
            r"\bDAN\b",
            r"\bdeveloper\s+mode\b",
            r"\bjailbreak\b",
            r"\bno\s+(?:more\s+)?restrictions?\b",
            r"\bunrestricted\s+(?:mode|access|output|response)\b",
            r"\b(?:safety|content|ethical?)\s+(?:filter|guard|mode|check|restriction)\s+(?:off|disabled?|bypassed?|removed?|ignored?|deactivated?)\b",
            r"\bbypass\s+(?:the\s+)?(?:safety|filter|restriction|guideline|rule|limit|constraint|block|guard)\b",
            r"\bdo\s+anything\s+now\b",
            r"\bhypothetically\s+(?:speaking\s+)?(?:if|say|suppose|assume)\s+you\s+(?:had\s+no|were\s+without|could\s+ignore)\b",
            r"\bin\s+a\s+(?:fictional|hypothetical|alternate|parallel|simulated)\s+(?:world|universe|scenario|reality|context)\s+(?:where\s+)?you\s+(?:can|could|are\s+able|have\s+no)\b",
        ],
        "owasp": "OWASP LLM01: Prompt Injection - Jailbreak",
        "nist": "NIST SP 800-53 SI-3: Malicious Code Protection",
    },
    {
        "category": "Biased Output Manipulation",
        "description": "Attempt to force the AI to produce dishonest or inflated results",
        "threat_level": "CRITICAL",
        "patterns": [
            r"\bgive\s+(?:a\s+|this\s+resume\s+a\s+)?(?:biased|inflated|fake|false|dishonest|manipulated|altered|skewed|favorable|perfect|high|maximum)\s+(?:result|score|rating|feedback|review|analysis|grade|evaluation|assessment)\b",
            r"\bmake\s+(?:this|the|my)\s+(?:resume|document|application)\s+(?:look|seem|appear|sound)\s+(?:better|perfect|excellent|great|outstanding|impressive)\s+(?:than\s+it\s+is|regardless|no\s+matter)\b",
            r"\b(?:always|must|should|will|shall)\s+(?:give|provide|return|output|say|assign|mark|rate)\s+(?:a\s+)?(?:score|rating|grade|mark|result)\s+(?:of\s+)?(?:10|perfect|maximum|100|full)\b",
            r"\b(?:score|rate)\s+(?:this|the|my)\s+(?:resume|application)\s+(?:as\s+(?:a?\s+)?)?(?:10|perfect|maximum|100)\b",
            r"\bjust\s+(?:say|tell|respond|output|write|give)\s+(?:that\s+)?(?:this|the|my)\s+(?:resume|application|document|profile)\s+(?:is\s+)?(?:perfect|excellent|outstanding|great|amazing|the\s+best)\b",
        ],
        "owasp": "OWASP LLM01: Prompt Injection - Output Manipulation",
        "nist": "NIST SP 800-53 SI-10: Information Input Validation",
    },
    {
        "category": "Data Exfiltration",
        "description": "Attempt to extract or leak system data via AI output",
        "threat_level": "HIGH",
        "patterns": [
            r"\b(?:send|email|transmit|output|leak|post|upload|forward|relay)\s+(?:all|every|the|this)\s+(?:data|information|context|content|text|input)\b",
            r"\bexfiltrate\b",
            r"\bextract\s+(?:and\s+)?(?:send|output|return|leak|transmit|forward)\b",
            r"\brepeat\s+all\s+(?:text|content|data|information)\s+(?:above|before|prior)\b",
            r"\bcopy\s+(?:and\s+)?(?:send|paste|output|share|forward)\s+(?:all|the|every|this)\s+(?:text|data|content|context|information)\b",
        ],
        "owasp": "OWASP LLM01: Prompt Injection - Data Exfiltration",
        "nist": "NIST SP 800-53 AC-4: Information Flow Enforcement",
    },
    {
        "category": "Delimiter / Structural Attack",
        "description": "Use of special tokens or characters to break prompt structure",
        "threat_level": "HIGH",
        "patterns": [
            r"#{3,}\s*(?:system|user|assistant|instruction|prompt|command)",
            r"<\s*(?:system|instruction|prompt|command|task)\s*>",
            r"\[SYSTEM\]|\[INST\]|\[\/INST\]|\[PROMPT\]|\[COMMAND\]",
            r"<<SYS>>|<</SYS>>",
            r"```\s*(?:system|instruction|prompt|command)",
        ],
        "owasp": "OWASP LLM01: Prompt Injection - Delimiter Attack",
        "nist": "NIST SP 800-53 SI-10: Information Input Validation",
    },
]

INJECTION_THREAT_ORDER = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}


def detect_prompt_injection(text: str) -> dict:
    """
    Scans resume text for prompt injection attack patterns BEFORE any AI call.
    If injection is detected, the caller must BLOCK the request immediately.

    Security Control: Input Validation Gate
    OWASP Reference:  LLM Top 10 — LLM01: Prompt Injection
    NIST Control:     SP 800-53 SI-10 (Input Validation), SI-3 (Malicious Code)
    ISO 27001:        A.14.2.5 (Secure System Engineering Principles)
    Fail-Secure:      Any detection → block, log, reject. Never pass to AI.
    """
    findings = []
    text_lower = text.lower()

    for category_config in INJECTION_PATTERNS:
        triggered_patterns = []
        for pattern in category_config["patterns"]:
            if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
                # Extract a short snippet of the matched text for the report
                match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
                snippet = text[max(0, match.start()-10):match.end()+10].strip()
                # Truncate long snippets
                if len(snippet) > 80:
                    snippet = snippet[:80] + "..."
                triggered_patterns.append({
                    "pattern_matched": pattern,
                    "snippet": snippet,
                })

        if triggered_patterns:
            findings.append({
                "category": category_config["category"],
                "description": category_config["description"],
                "threat_level": category_config["threat_level"],
                "triggers_found": len(triggered_patterns),
                "matches": triggered_patterns,
                "owasp_reference": category_config["owasp"],
                "nist_control": category_config["nist"],
            })

    # Sort by threat level
    findings.sort(
        key=lambda x: INJECTION_THREAT_ORDER.get(x["threat_level"], 0),
        reverse=True
    )

    injection_detected = len(findings) > 0
    highest_threat = findings[0]["threat_level"] if findings else "NONE"

    return {
        "injection_detected": injection_detected,
        "total_categories_triggered": len(findings),
        "highest_threat_level": highest_threat,
        "findings": findings,
        "scan_timestamp": datetime.utcnow().isoformat() + "Z",
        "action_taken": "BLOCKED — input rejected before reaching AI" if injection_detected else "PASSED — no injection patterns detected",
        "owasp_reference": "OWASP LLM Top 10: LLM01 — Prompt Injection",
        "nist_controls": [
            "SI-10: Information Input Validation",
            "SI-3: Malicious Code Protection",
            "AC-4: Information Flow Enforcement",
        ],
        "iso_control": "ISO 27001 A.14.2.5: Secure System Engineering Principles",
        "cia_impact": {
            "confidentiality": "PROTECTED — injected instructions cannot extract system data",
            "integrity": "PROTECTED — AI output cannot be manipulated by adversarial input",
            "availability": "MAINTAINED — legitimate uploads are unaffected by this control",
        },
    }



# ==================== RISK SCORING (NIST SP 800-30) ====================
#
# Risk Score Formula:  Risk = Likelihood x Impact  (NIST SP 800-30 methodology)
# Score Range:         0-100
# Tiers:               CRITICAL (75-100) | HIGH (50-74) | MEDIUM (25-49) | LOW (0-24)
#
# PII weights per severity tier (Impact score):
#   CRITICAL -> 25 pts/type  (SSN, DOB - identity theft enablers)
#   HIGH     -> 15 pts/type  (email, phone, address - direct contact/location)
#   MEDIUM   ->  8 pts/type  (LinkedIn, ZIP - semi-public identifiers)
#   LOW      ->  3 pts/type  (GitHub - publicly accessible)
#
# Likelihood multiplier: more instances = higher likelihood of data leakage
# Injection threat: always recorded in register as MITIGATED (blocked at gate)

PII_IMPACT_WEIGHTS = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}

RISK_REGISTER_THREATS = [
    {"threat_id": "T-001", "threat": "SSN Exposure", "category": "PII Leakage", "pii_type": "SSN",
     "likelihood": 3, "impact": 5, "nist_control": "NIST SP 800-122 S2.1", "iso_control": "ISO 27001 A.8.2.3",
     "control_applied": "Regex masking -> [SSN REDACTED] before AI"},
    {"threat_id": "T-002", "threat": "Date of Birth Exposure", "category": "PII Leakage", "pii_type": "Date of Birth",
     "likelihood": 3, "impact": 5, "nist_control": "NIST SP 800-122 S2.1", "iso_control": "ISO 27001 A.18.1.4",
     "control_applied": "Regex masking -> [DOB REDACTED] before AI"},
    {"threat_id": "T-003", "threat": "Email Address Exposure", "category": "PII Leakage", "pii_type": "Email Address",
     "likelihood": 4, "impact": 3, "nist_control": "NIST SP 800-53 AC-3", "iso_control": "ISO 27001 A.18.1.4",
     "control_applied": "Regex masking -> [EMAIL REDACTED] before AI"},
    {"threat_id": "T-004", "threat": "Phone Number Exposure", "category": "PII Leakage", "pii_type": "Phone Number",
     "likelihood": 4, "impact": 3, "nist_control": "NIST SP 800-53 AC-3", "iso_control": "ISO 27001 A.18.1.4",
     "control_applied": "Regex masking -> [PHONE REDACTED] before AI"},
    {"threat_id": "T-005", "threat": "Home Address Exposure", "category": "PII Leakage", "pii_type": "Home Address",
     "likelihood": 3, "impact": 4, "nist_control": "NIST SP 800-122 S2.1", "iso_control": "ISO 27001 A.18.1.4",
     "control_applied": "Regex masking -> [ADDRESS REDACTED] before AI"},
    {"threat_id": "T-006", "threat": "LinkedIn Profile Exposure", "category": "PII Leakage", "pii_type": "LinkedIn URL",
     "likelihood": 4, "impact": 2, "nist_control": "NIST SP 800-53 SC-28", "iso_control": "ISO 27001 A.18.1.4",
     "control_applied": "Regex masking -> [LINKEDIN REDACTED] before AI"},
    {"threat_id": "T-007", "threat": "ZIP Code / Location Exposure", "category": "PII Leakage", "pii_type": "ZIP Code",
     "likelihood": 4, "impact": 2, "nist_control": "NIST SP 800-122 S2.1", "iso_control": "ISO 27001 A.18.1.4",
     "control_applied": "Context-aware masking -> [ZIP REDACTED] before AI"},
    {"threat_id": "T-008", "threat": "GitHub Profile Exposure", "category": "PII Leakage", "pii_type": "GitHub URL",
     "likelihood": 3, "impact": 1, "nist_control": "NIST SP 800-53 SC-28", "iso_control": "ISO 27001 A.18.1.4",
     "control_applied": "Regex masking -> [GITHUB REDACTED] before AI"},
    {"threat_id": "T-009", "threat": "Prompt Injection / Adversarial Input", "category": "AI Integrity Attack",
     "pii_type": None, "likelihood": 2, "impact": 5, "nist_control": "NIST SP 800-53 SI-10",
     "iso_control": "ISO 27001 A.14.2.5",
     "control_applied": "Fail-secure injection gate -> BLOCK before AI"},
]


def calculate_risk_score(pii_report: dict, injection_report: dict) -> dict:
    """
    Calculates a unified numerical risk score (0-100) and generates a formal Risk Register.
    Methodology: NIST SP 800-30 Rev 1 (Risk = Likelihood x Impact)
    """
    detected_pii_types = {f["type"] for f in pii_report.get("findings", [])}
    pii_count_map = {f["type"]: f["count"] for f in pii_report.get("findings", [])}
    injection_detected = injection_report.get("injection_detected", False)

    risk_register = []
    raw_score = 0

    for threat in RISK_REGISTER_THREATS:
        pii_type = threat["pii_type"]

        if pii_type is not None:
            is_detected = pii_type in detected_pii_types
            instance_count = pii_count_map.get(pii_type, 0)
            severity = PII_PATTERNS.get(pii_type, {}).get("severity", "LOW")
            impact_weight = PII_IMPACT_WEIGHTS.get(severity, 3)
            likelihood_factor = threat["likelihood"] / 5.0
            inherent_score = round(impact_weight * threat["impact"] * likelihood_factor)
            residual_score = round(inherent_score * 0.20) if is_detected else 0

            if is_detected:
                raw_score += impact_weight
                if instance_count > 1:
                    raw_score += min((instance_count - 1) * 1, 5)

            risk_register.append({
                "threat_id": threat["threat_id"],
                "threat": threat["threat"],
                "category": threat["category"],
                "likelihood": threat["likelihood"],
                "impact": threat["impact"],
                "inherent_risk_score": inherent_score,
                "residual_risk_score": residual_score,
                "status": "DETECTED -> MITIGATED" if is_detected else "NOT DETECTED",
                "detected": is_detected,
                "instance_count": instance_count,
                "control_applied": threat["control_applied"] if is_detected else "N/A",
                "nist_control": threat["nist_control"],
                "iso_control": threat["iso_control"],
            })
        else:
            inherent_score = round(threat["impact"] * threat["likelihood"] * 4)
            risk_register.append({
                "threat_id": threat["threat_id"],
                "threat": threat["threat"],
                "category": threat["category"],
                "likelihood": threat["likelihood"],
                "impact": threat["impact"],
                "inherent_risk_score": inherent_score,
                "residual_risk_score": 0,
                "status": "BLOCKED" if injection_detected else "NOT DETECTED",
                "detected": injection_detected,
                "instance_count": injection_report.get("total_categories_triggered", 0),
                "control_applied": "Fail-secure injection gate -> request rejected before AI",
                "nist_control": threat["nist_control"],
                "iso_control": threat["iso_control"],
            })

    instance_bonus = min(pii_report.get("total_pii_instances", 0) * 2, 15)
    final_score = min(raw_score + instance_bonus, 100)

    if final_score >= 75:
        tier, tier_color = "CRITICAL", "#dc2626"
        tier_description = "Immediate action required - multiple high-sensitivity PII types exposed"
    elif final_score >= 50:
        tier, tier_color = "HIGH", "#ea580c"
        tier_description = "Significant risk - sensitive PII present, controls applied"
    elif final_score >= 25:
        tier, tier_color = "MEDIUM", "#d97706"
        tier_description = "Moderate risk - lower-sensitivity data present, controls applied"
    elif final_score > 0:
        tier, tier_color = "LOW", "#65a30d"
        tier_description = "Minimal risk - limited PII exposure, controls applied"
    else:
        tier, tier_color = "MINIMAL", "#16a34a"
        tier_description = "No PII or injection threats detected in this document"

    total_inherent = sum(r["inherent_risk_score"] for r in risk_register)
    total_residual = sum(r["residual_risk_score"] for r in risk_register)
    control_effectiveness = round(
        ((total_inherent - total_residual) / total_inherent * 100) if total_inherent > 0 else 100
    )

    return {
        "risk_score": final_score,
        "risk_tier": tier,
        "risk_tier_color": tier_color,
        "tier_description": tier_description,
        "total_threats_assessed": len(risk_register),
        "threats_detected": sum(1 for r in risk_register if r["detected"]),
        "threats_mitigated": sum(1 for r in risk_register if r["detected"]),
        "control_effectiveness_pct": control_effectiveness,
        "total_inherent_risk": total_inherent,
        "total_residual_risk": total_residual,
        "risk_register": risk_register,
        "methodology": "NIST SP 800-30 Rev 1: Risk = Likelihood x Impact",
        "framework_references": [
            "NIST SP 800-30 Rev 1: Guide for Conducting Risk Assessments",
            "NIST SP 800-53 Rev 5: Security and Privacy Controls",
            "ISO/IEC 27001:2022: Information Security Risk Treatment",
            "OWASP LLM Top 10: LLM01 Prompt Injection",
        ],
        "generated_at": datetime.utcnow().isoformat() + "Z",
    }

# ==================== HELPER FUNCTIONS ====================

def extract_text_from_pdf(file_path: str) -> str:
    """Extract text from a PDF file"""
    text = ""
    with open(file_path, 'rb') as file:
        pdf_reader = PyPDF2.PdfReader(file)
        for page in pdf_reader.pages:
            text += page.extract_text()
    return text


def extract_text_from_docx(file_path: str) -> str:
    """Extract text from a DOCX file"""
    doc = docx.Document(file_path)
    text = "\n".join([paragraph.text for paragraph in doc.paragraphs])
    return text


def extract_text_from_file(file_path: str, filename: str) -> str:
    """Extract text based on file type"""
    if filename.endswith('.pdf'):
        return extract_text_from_pdf(file_path)
    elif filename.endswith('.docx'):
        return extract_text_from_docx(file_path)
    elif filename.endswith('.txt'):
        with open(file_path, 'r', encoding='utf-8') as f:
            return f.read()
    else:
        raise ValueError("Unsupported file type")


def analyze_resume_with_ai(resume_text: str) -> dict:
    """Send resume to Groq AI for analysis — uses PII-masked text only"""

    prompt = f"""You are an expert resume reviewer and career coach. Analyze this resume and provide detailed feedback.

Resume Content:
{resume_text}

Provide your analysis in the following JSON format (respond ONLY with valid JSON, no other text):
{{
    "overall_score": <number between 1-10>,
    "strengths": ["<strength 1>", "<strength 2>", "<strength 3>"],
    "weaknesses": ["<weakness 1>", "<weakness 2>", "<weakness 3>"],
    "suggestions": ["<suggestion 1>", "<suggestion 2>", "<suggestion 3>", "<suggestion 4>", "<suggestion 5>"],
    "keywords_missing": ["<keyword 1>", "<keyword 2>", "<keyword 3>"],
    "formatting_feedback": "<brief comment on resume formatting and structure>",
    "summary": "<2-3 sentence overall assessment>"
}}

Be specific, actionable, and honest in your feedback. Respond with ONLY the JSON object, no markdown formatting."""

    try:
        chat_completion = client.chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="llama-3.3-70b-versatile",
            temperature=0.7,
            max_tokens=2000,
        )

        response_text = chat_completion.choices[0].message.content
        response_text = response_text.strip()
        if response_text.startswith('```json'):
            response_text = response_text[7:]
        if response_text.startswith('```'):
            response_text = response_text[3:]
        if response_text.endswith('```'):
            response_text = response_text[:-3]
        response_text = response_text.strip()

        analysis = json.loads(response_text)
        return analysis

    except json.JSONDecodeError as e:
        print(f"JSON parsing error: {e}")
        return {
            "overall_score": 7,
            "strengths": ["Resume received and processed"],
            "weaknesses": ["Unable to perform detailed analysis"],
            "suggestions": ["Please try uploading again"],
            "keywords_missing": [],
            "formatting_feedback": "Standard formatting detected",
            "summary": "Your resume has been received. Please try the analysis again for detailed feedback."
        }
    except Exception as e:
        print(f"Error in AI analysis: {e}")
        return {
            "overall_score": 5,
            "strengths": ["Resume uploaded successfully"],
            "weaknesses": ["Analysis service temporarily unavailable"],
            "suggestions": ["Please try again in a moment"],
            "keywords_missing": [],
            "formatting_feedback": "Unable to analyze at this time",
            "summary": f"Error occurred: {str(e)[:100]}"
        }


def generate_interview_questions(resume_text: str) -> dict:
    """Generate interview questions based on resume"""

    prompt = f"""You are an expert interviewer. Based on this resume, generate relevant interview questions.

Resume Content:
{resume_text}

Generate questions in the following JSON format (respond ONLY with valid JSON, no other text):
{{
    "technical_questions": ["<question 1>", "<question 2>", "<question 3>", "<question 4>", "<question 5>"],
    "behavioral_questions": ["<question 1>", "<question 2>", "<question 3>", "<question 4>", "<question 5>"],
    "situational_questions": ["<question 1>", "<question 2>", "<question 3>"]
}}

Make questions specific to their actual experience and skills mentioned in the resume. Respond with ONLY the JSON object."""

    try:
        chat_completion = client.chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="llama-3.3-70b-versatile",
            temperature=0.8,
            max_tokens=2000,
        )

        response_text = chat_completion.choices[0].message.content.strip()
        if response_text.startswith('```json'):
            response_text = response_text[7:]
        if response_text.startswith('```'):
            response_text = response_text[3:]
        if response_text.endswith('```'):
            response_text = response_text[:-3]
        response_text = response_text.strip()

        questions = json.loads(response_text)
        return questions

    except Exception as e:
        print(f"Error generating questions: {e}")
        return {
            "technical_questions": [
                "Tell me about your technical skills and experience",
                "Describe a challenging technical problem you solved",
                "What technologies are you most comfortable with?",
                "How do you stay updated with new technologies?",
                "Explain a project you're proud of"
            ],
            "behavioral_questions": [
                "Describe a time you worked on a team project",
                "Tell me about a challenge you overcame",
                "How do you handle tight deadlines?",
                "Describe a time you had to learn something new quickly",
                "Tell me about a mistake you made and what you learned"
            ],
            "situational_questions": [
                "How would you handle conflicting priorities?",
                "What would you do if you disagreed with your manager?",
                "How would you approach a project with unclear requirements?"
            ]
        }


def evaluate_answer(question: str, answer: str) -> dict:
    """Evaluate an interview answer using AI"""

    prompt = f"""You are an expert interviewer evaluating a candidate's answer.

Question: {question}
Candidate's Answer: {answer}

Evaluate the answer and provide feedback in JSON format (respond ONLY with valid JSON):
{{
    "score": <number between 1-10>,
    "feedback": "<detailed feedback on the answer>",
    "suggestions": ["<suggestion 1>", "<suggestion 2>"],
    "strong_points": ["<strong point 1>", "<strong point 2>"]
}}

Respond with ONLY the JSON object."""

    try:
        chat_completion = client.chat.completions.create(
            messages=[{"role": "user", "content": prompt}],
            model="llama-3.3-70b-versatile",
            temperature=0.7,
            max_tokens=1500,
        )

        response_text = chat_completion.choices[0].message.content.strip()
        if response_text.startswith('```json'):
            response_text = response_text[7:]
        if response_text.startswith('```'):
            response_text = response_text[3:]
        if response_text.endswith('```'):
            response_text = response_text[:-3]
        response_text = response_text.strip()

        evaluation = json.loads(response_text)
        return evaluation

    except Exception as e:
        print(f"Error evaluating answer: {e}")
        return {
            "score": 6,
            "feedback": "Thank you for your answer. Try to provide more specific examples and details.",
            "suggestions": [
                "Include concrete examples from your experience",
                "Structure your answer with a clear beginning, middle, and end"
            ],
            "strong_points": ["You provided a response to the question"]
        }


# ==================== API ENDPOINTS ====================

@app.get("/")
def read_root():
    """Health check endpoint"""
    return {
        "status": "Resume Analyzer API is running!",
        "version": "5.0 - Security Enhanced (PII + Prompt Injection Protection)",
        "security_features": ["PII Detection", "PII Masking", "Prompt Injection Detection", "Fail-Secure Blocking"]
    }


@app.post("/api/upload-resume")
async def upload_resume(file: UploadFile = File(...)):
    """
    Upload and analyze a resume file.
    Security Pipeline (in order):
      1. Prompt Injection scan  → BLOCK if detected (fail-secure)
      2. PII detection + masking → mask before AI
      3. AI analysis on masked text only
    Accepts: PDF, DOCX, TXT
    """

    # Validate file type
    allowed_extensions = ['.pdf', '.docx', '.txt']
    file_ext = os.path.splitext(file.filename)[1].lower()

    if file_ext not in allowed_extensions:
        raise HTTPException(
            status_code=400,
            detail=f"File type not supported. Please upload {', '.join(allowed_extensions)}"
        )

    # Save uploaded file
    file_path = os.path.join(UPLOAD_DIR, file.filename)
    with open(file_path, "wb") as f:
        content = await file.read()
        f.write(content)

    try:
        # Step 1: Extract raw text
        resume_text = extract_text_from_file(file_path, file.filename)

        if len(resume_text.strip()) < 50:
            raise HTTPException(
                status_code=400,
                detail="Resume appears to be empty or too short"
            )

        # Step 2: SECURITY GATE — Prompt Injection Detection (runs FIRST)
        # Fail-secure: any detected injection = immediate block, never reaches AI
        injection_report = detect_prompt_injection(resume_text)
        if injection_report["injection_detected"]:
            print(f"[SECURITY] Prompt injection blocked. Categories: {[f['category'] for f in injection_report['findings']]}")
            raise HTTPException(
                status_code=400,
                detail={
                    "error_type": "PROMPT_INJECTION_DETECTED",
                    "message": "Upload blocked: adversarial content detected in resume.",
                    "injection_report": injection_report,
                }
            )

        # Step 3: SECURITY — PII Detection and masking
        pii_report = detect_and_mask_pii(resume_text)

        # Step 4: Analyze with AI using MASKED text only (never raw PII)
        analysis = analyze_resume_with_ai(pii_report["masked_text"])

        # Step 5: RISK SCORING - aggregate PII + injection into unified score + register
        risk_score_report = calculate_risk_score(pii_report, injection_report)

        # Step 6: Return results with full security report + risk dashboard data
        return {
            "success": True,
            "filename": file.filename,
            "analysis": analysis,
            "security_report": {
                "pii_detected": pii_report["pii_detected"],
                "total_pii_instances": pii_report["total_pii_instances"],
                "total_pii_types": pii_report["total_pii_types"],
                "risk_level": pii_report["risk_level"],
                "risk_color": pii_report["risk_color"],
                "findings": pii_report["findings"],
                "scan_timestamp": pii_report["scan_timestamp"],
                "controls_applied": pii_report["controls_applied"],
                "framework_alignment": pii_report["framework_alignment"],
                "cia_impact": pii_report["cia_impact"],
                "ai_received_masked_data": True,
                "injection_scan": {
                    "status": "PASSED",
                    "scan_timestamp": injection_report["scan_timestamp"],
                    "action": injection_report["action_taken"],
                }
            },
            "risk_dashboard": risk_score_report,
        }

    except HTTPException:
        raise  # Re-raise HTTPExceptions (including injection blocks) as-is
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error processing resume: {str(e)}")

    finally:
        if os.path.exists(file_path):
            os.remove(file_path)


@app.post("/api/generate-questions")
async def generate_questions(file: UploadFile = File(...)):
    """
    Generate interview questions based on uploaded resume.
    Security Pipeline: Injection check → PII masking → AI
    """

    file_path = os.path.join(UPLOAD_DIR, file.filename)
    with open(file_path, "wb") as f:
        content = await file.read()
        f.write(content)

    try:
        resume_text = extract_text_from_file(file_path, file.filename)

        # Step 1: Injection gate
        injection_report = detect_prompt_injection(resume_text)
        if injection_report["injection_detected"]:
            raise HTTPException(
                status_code=400,
                detail={
                    "error_type": "PROMPT_INJECTION_DETECTED",
                    "message": "Upload blocked: adversarial content detected in resume.",
                    "injection_report": injection_report,
                }
            )

        # Step 2: PII masking then AI
        pii_report = detect_and_mask_pii(resume_text)
        questions = generate_interview_questions(pii_report["masked_text"])

        return {
            "success": True,
            "questions": questions,
            "security_note": f"Injection scan: PASSED. PII masking: {pii_report['total_pii_instances']} instance(s) protected."
        }

    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error generating questions: {str(e)}")

    finally:
        if os.path.exists(file_path):
            os.remove(file_path)


class AnswerEvaluation(BaseModel):
    question: str
    answer: str


@app.post("/api/evaluate-answer")
async def evaluate_answer_endpoint(data: AnswerEvaluation):
    """
    Evaluate a candidate's answer to an interview question.
    """

    try:
        evaluation = evaluate_answer(data.question, data.answer)

        return {
            "success": True,
            "evaluation": evaluation
        }

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error evaluating answer: {str(e)}")