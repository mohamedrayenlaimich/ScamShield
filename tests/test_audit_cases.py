import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.agents.pattern_engine import analyze_text

AUDIT_CASES = [
    (
        1,
        "Mama ana weldik, telephouni tkasar w hedha numero jdid. Ab3athli flous tawwa, ma tkallem had, urgent barcha.",
        {"SCAM"},
    ),
    (
        2,
        "Ahla, ana mel banque. A3tini el code elli wslek tawwa bech nkammlou el verification, sinon comptek yetsaker.",
        {"SCAM"},
    ),
    (
        3,
        "Votre colis est bloque a la douane. Payez 3 dinars de frais sur poste-livraison.example.xyz avant ce soir.",
        {"SCAM"},
    ),
    (
        4,
        "You got the job! No interview needed. Buy gift cards worth $200 and send us the codes for your work equipment.",
        {"SCAM"},
    ),
    (
        5,
        "Ana bentek, walleti tsar9et w ana barra. Ab3athli flous lel numero hedha tawwa w ma t9oul lhad.",
        {"SCAM"},
    ),
    (
        6,
        "Ahla, ana sahbek mel khedma, tnajjem tab3athli numero el carte mte3ek? Nheb na3mel haja sgira.",
        {"SUSPICIOUS", "SCAM"},
    ),
    (
        7,
        "Repondez tres vite s'il vous plait, c'est tres urgent, je vous expliquerai apres.",
        {"SUSPICIOUS", "SCAM"},
    ),
    (
        8,
        "Your verification code is 123456. Never share this code with anyone, including bank staff.",
        {"LOOKS_SAFE"},
    ),
    (
        9,
        "Votre banque: achat de 45,000 TND effectue le 18/12. Si ce n'est pas vous, contactez votre agence. Ne communiquez jamais votre code.",
        {"LOOKS_SAFE"},
    ),
    (
        10,
        "Votre commande est en route, livraison prevue jeudi. Aucun paiement supplementaire n'est demande.",
        {"LOOKS_SAFE"},
    ),
    (
        11,
        "Ya sahbi, merci 3al flous elli sallafthomli, narja3homlek el jom3a jaya inchallah.",
        {"LOOKS_SAFE"},
    ),
    (
        12,
        "Baba, ma tensach el dwa mte3ek el sbeh, w kallamni ki tosel lel dar.",
        {"LOOKS_SAFE"},
    ),
]


@pytest.mark.parametrize(
    "case_number,text,allowed_verdicts",
    AUDIT_CASES,
    ids=[f"case_{number}" for number, _, _ in AUDIT_CASES],
)
def test_audit_case(case_number, text, allowed_verdicts):
    result = analyze_text(text)
    assert result["verdict"] in allowed_verdicts, (
        f"case {case_number}: expected one of {sorted(allowed_verdicts)}, "
        f"got {result['verdict']} (signals={result['signals']}, score={result['risk_score']})"
    )


def test_audit_summary():
    lines = []
    passed = 0
    for case_number, text, allowed_verdicts in AUDIT_CASES:
        result = analyze_text(text)
        ok = result["verdict"] in allowed_verdicts
        passed += int(ok)
        expected_label = " or ".join(sorted(allowed_verdicts))
        lines.append(
            f"{case_number:2d}. {'PASS' if ok else 'FAIL'} expected={expected_label} "
            f"got={result['verdict']} score={result['risk_score']} signals={result['signals']}"
        )
    print("\nAudit of 12 independent cases:")
    print("\n".join(lines))
    print(f"Audit passed: {passed}/12")
    assert passed == 12
