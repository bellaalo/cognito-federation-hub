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
    architecture = (ROOT / "docs" / "architecture.md").read_text()
    lowered = text.lower()
    assert "reference" in lowered
    assert "demo" in lowered
    assert "```mermaid" not in text
    assert "```mermaid" not in architecture
    assert "docs/diagrams/architecture.png" in text
    assert "docs/diagrams/sign-in-flow.png" in text
    assert "docs/diagrams/architecture.drawio" in text
    assert "docs/diagrams/sign-in-flow.drawio" in text
    assert "diagrams/account-linking.png" in architecture
    assert "diagrams/token-claims.png" in architecture
    assert "/saml2/idpresponse" in text
    assert "/oauth2/idpresponse" in text
    assert "idp_identifier" in text
    assert "AdminLinkProviderForUser" in text
    for phrase in ("99.9%", "reduces login", "faster than", "ms latency"):
        assert phrase not in lowered


def test_drawio_diagrams_exist_and_use_native_stencils():
    diagrams = {
        "architecture": ("mxgraph.aws4.resourceIcon", "mxgraph.azure.azure_active_directory"),
        "sign-in-flow": ("mxgraph.aws4.resourceIcon", "mxgraph.office.users.user"),
        "account-linking": ("mxgraph.aws4.resourceIcon",),
        "token-claims": ("mxgraph.aws4.resourceIcon", "mxgraph.office.security.token"),
    }
    for name, needles in diagrams.items():
        source = ROOT / "docs" / "diagrams" / f"{name}.drawio"
        render = ROOT / "docs" / "diagrams" / f"{name}.png"
        assert source.is_file()
        assert render.is_file()
        xml = source.read_text()
        assert "mxfile" in xml
        assert "image=http://" not in xml
        assert "image=https://" not in xml
        for needle in needles:
            assert needle in xml
        assert render.stat().st_size > 10_000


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
