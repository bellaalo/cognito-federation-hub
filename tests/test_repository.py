from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIRED_DOCS = [
    "docs/architecture.md",
    "docs/okta.md",
    "docs/entra.md",
    "docs/google.md",
]


def test_license_is_mit():
    text = (ROOT / "LICENSE").read_text()
    assert text.startswith("MIT License")
    assert "THE SOFTWARE IS PROVIDED \"AS IS\"" in text


def test_readme_marks_the_project_as_a_reference_demo_and_documents_the_flow():
    text = (ROOT / "README.md").read_text()
    lowered = text.lower()
    assert "reference" in lowered
    assert "demo" in lowered
    assert "sequenceDiagram" in text
    assert "/saml2/idpresponse" in text
    assert "/oauth2/idpresponse" in text
    assert "idp_identifier" in text
    assert "AdminLinkProviderForUser" in text
    for phrase in ("99.9%", "reduces login", "faster than", "ms latency"):
        assert phrase not in lowered


def test_idp_docs_and_workflow_exist():
    for relative in REQUIRED_DOCS:
        assert (ROOT / relative).is_file()
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "terraform validate" in workflow
    assert "pytest" in workflow


def test_example_configuration_does_not_enable_providers_or_embed_key_material():
    example = (ROOT / "infra" / "terraform.tfvars.example").read_text()
    assert "enable_okta   = false" in example or "enable_okta = false" in example
    assert "enable_entra  = false" in example or "enable_entra = false" in example
    assert "enable_google = false" in example
    access_key_prefix = "AK" + "IA"
    private_key_marker = "BEGIN " + "PRIVATE KEY"
    assert access_key_prefix not in example
    assert private_key_marker not in example

    tracked_text = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in {".git", "node_modules", ".terraform", ".build", "__pycache__"} for part in path.parts):
            continue
        if path.suffix.lower() not in {".py", ".js", ".md", ".tf", ".yml", ".yaml", ".json", ".example", ".txt"}:
            if path.name not in {"LICENSE", "Makefile"}:
                continue
        tracked_text.append(path.read_text(errors="ignore"))
    combined = "\n".join(tracked_text)
    assert access_key_prefix not in combined
    assert "BEGIN " + "RSA PRIVATE KEY" not in combined
    assert private_key_marker not in combined
