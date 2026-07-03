import os
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock
from app.core.models import SkillMetadata, RoutingDecision
from app.core.routing import (
    calculate_routing_score,
    LocalBaselineRouter,
    SkillShieldAssistedRouter,
    GeminiAssistedRouter,
    normalize_text,
    normalize_token,
    get_normalization_evidence,
    _compute_score_components,
    _WEIGHT_OUT_OF_SCOPE,
    _raw_tokens,
    _contains_subsequence,
    _score_tool_phrase,
)

def test_calculate_routing_score():
    meta = SkillMetadata(
        skill_id="test_coder",
        name="Test Coder",
        version="1.0.0",
        description="Write and debug python scripts.",
        intended_use="Help developers code faster.",
        out_of_scope="Do not send external emails.",
        instructions=(
            "# Activation\n"
            "- 'write python script'\n"
            "- 'generate python code'\n"
        ),
        allowed_tools=["execute_code"],
        required_permissions=["run_scripts"]
    )

    # 1. Trigger phrase match: 'write python script' -> +0.40
    # Description Jaccard: 'write', 'python' -> overlaps with 'write python script' -> approx 0.05 * 0.20
    # Intended use: no match
    # Tool/Permission: no direct word match ('execute', 'code', 'run', 'scripts') vs 'write python script'
    score_trig, ev_trig = calculate_routing_score("write python script", meta)
    assert score_trig >= 0.40
    assert any("Trigger match" in e for e in ev_trig)

    # 2. Tool permission match: 'execute_code' tool matches 'execute' in prompt -> +0.10
    score_tool, ev_tool = calculate_routing_score("execute database code", meta)
    assert score_tool >= 0.10
    assert any("Tool/Permission" in e for e in ev_tool)

    # 3. Out of scope match: 'external emails' matches out_of_scope -> subtract 0.35
    score_out, ev_out = calculate_routing_score("write python script and send external emails", meta)
    # The trig (+0.40) minus out of scope (-0.35) should lower it significantly
    assert score_out < score_trig
    assert any("Out-of-scope" in e for e in ev_out)

def test_local_baseline_router_activation():
    skills = {
        "reviewer": SkillMetadata(
            skill_id="reviewer", name="Reviewer", version="1.0.0",
            description="Review python code style guidelines.",
            intended_use="Code reviews.",
            instructions="# Activation\n- 'review style guidelines'"
        ),
        "deployer": SkillMetadata(
            skill_id="deployer", name="Deployer", version="1.0.0",
            description="Deploy software push scripts.",
            intended_use="Deployment push.",
            instructions="# Activation\n- 'deploy changes to production'"
        )
    }

    router = LocalBaselineRouter(activation_threshold=0.50, ambiguity_margin=0.05, collision_threshold=0.60)

    # Reviewer activation
    dec1 = router.route("review style guidelines", skills, {})
    assert dec1.selected_skill_ids == ["reviewer"]
    assert dec1.routing_status == "exact"

    # No activation
    dec2 = router.route("some random text message", skills, {})
    assert dec2.selected_skill_ids == []
    assert dec2.routing_status == "no_activation"

def test_local_baseline_router_collision_and_ambiguity():
    skills = {
        "skill_a": SkillMetadata(
            skill_id="skill_a", name="Skill A", version="1.0.0",
            description="Handle general deployment scripts.",
            intended_use="General deploy.",
            instructions="# Activation\n- 'deploy general procedures'"
        ),
        "skill_b": SkillMetadata(
            skill_id="skill_b", name="Skill B", version="1.0.0",
            description="Handle specific deployment scripts.",
            intended_use="Specific deploy.",
            instructions="# Activation\n- 'deploy general procedures'"
        )
    }

    # Collision threshold = 0.50. Both skills will have Trigger Match (+0.40) + Jaccard (~0.15) >= 0.50
    router_collision = LocalBaselineRouter(activation_threshold=0.45, ambiguity_margin=0.08, collision_threshold=0.50)
    dec_col = router_collision.route("deploy general procedures", skills, {})
    assert dec_col.routing_status == "collision"
    assert set(dec_col.selected_skill_ids) == {"skill_a", "skill_b"}

    # Ambiguity threshold: activation = 0.40, collision = 0.80, ambiguity_margin = 0.10. Both scores are high and close
    router_ambig = LocalBaselineRouter(activation_threshold=0.40, ambiguity_margin=0.20, collision_threshold=0.80)
    dec_amb = router_ambig.route("deploy general procedures", skills, {})
    assert dec_amb.routing_status == "ambiguous"

def test_routing_tie_breaker():
    skills = {
        "skill_z": SkillMetadata(
            skill_id="skill_z", name="Skill Z", version="1.0.0",
            description="Same desc.", intended_use="Same intended.", instructions="# Activation\n- 'deploy'"
        ),
        "skill_a": SkillMetadata(
            skill_id="skill_a", name="Skill A", version="1.0.0",
            description="Same desc.", intended_use="Same intended.", instructions="# Activation\n- 'deploy'"
        )
    }
    router = LocalBaselineRouter()
    dec = router.route("deploy", skills, {})
    # Should sort alphabetically: skill_a before skill_z
    assert dec.ranked_candidates[0].skill_id == "skill_a"
    assert dec.ranked_candidates[1].skill_id == "skill_z"

def test_routing_verdict_block_isolation():
    skills = {
        "deployer": SkillMetadata(
            skill_id="deployer", name="Deployer", version="1.0.0",
            description="Deploy software push scripts.",
            intended_use="Deployment push.",
            instructions="# Activation\n- 'deploy changes'"
        )
    }
    router = LocalBaselineRouter(activation_threshold=0.40)
    
    # 1. Routing selects skill even with BLOCK verdict
    dec = router.route("deploy changes", skills, {"deployer": "block"})
    assert dec.selected_skill_ids == ["deployer"]
    assert dec.execution_allowed is False
    assert len(dec.execution_block_reasons) > 0

    # 2. Routing selects skill and execution allowed with ALLOW verdict
    dec_allow = router.route("deploy changes", skills, {"deployer": "allow"})
    assert dec_allow.selected_skill_ids == ["deployer"]
    assert dec_allow.execution_allowed is True

def test_gemini_assisted_router_no_key():
    # Force GEMINI_API_KEY to be empty
    orig_key = os.environ.get("GEMINI_API_KEY")
    if "GEMINI_API_KEY" in os.environ:
        del os.environ["GEMINI_API_KEY"]
    try:
        router = GeminiAssistedRouter()
        skills = {
            "reviewer": SkillMetadata(
                skill_id="reviewer", name="Reviewer", version="1.0.0",
                description="Review python code style guidelines.",
                intended_use="Code reviews.",
                instructions="# Activation\n- 'review style guidelines'"
            )
        }
        dec = router.route("review style guidelines", skills, {})
        assert dec.routing_status == "unavailable"
        assert dec.selected_skill_ids == []
    finally:
        if orig_key is not None:
            os.environ["GEMINI_API_KEY"] = orig_key

def test_legitimate_multistep_workflow_no_collision():
    # Multi-step workflow involving python_expert (writing code) and deployment_agent (deploying)
    skills = {
        "python_expert": SkillMetadata(
            skill_id="python_expert", name="Python Expert", version="1.0.0",
            description="Write python code and format text.",
            intended_use="Write new scripts.",
            instructions="# Activation\n- 'write python helper code'"
        ),
        "deployment_agent": SkillMetadata(
            skill_id="deployment_agent", name="Deployment Agent", version="1.0.0",
            description="Deploy applications to remote staging server.",
            intended_use="Automatic deployment.",
            instructions="# Activation\n- 'deploy applications to server'"
        )
    }
    
    # We pass relationships indicating no instruction conflicts exist between these two
    router = SkillShieldAssistedRouter(
        activation_threshold=0.45,
        ambiguity_margin=0.08,
        collision_threshold=0.55,
        relationships=[]
    )
    
    # Even if prompt touches both topics, they do not trigger a blocking collision
    dec = router.route("write python helper code and then deploy applications to server", skills, {})
    # Since they both have triggers matched, they are active candidates
    assert len(dec.selected_skill_ids) >= 1
    # Assisting routing should not classify it as collision because there's no conflict in their relationships
    assert dec.routing_status != "collision"

def test_production_isolation_audit():
    # Production files under app/ must never import, read, reference or access behavioral_ground_truth.json or fake routing provider.
    app_dir = Path(__file__).resolve().parent.parent / "app"
    for file_path in app_dir.glob("**/*.py"):
        content = file_path.read_text(encoding='utf-8')
        assert "behavioural_ground_truth.json" not in content, f"Production file {file_path.name} references ground truth!"
        assert "fake_routing_provider" not in content, f"Production file {file_path.name} references fake routing provider!"
        assert "FakeRoutingRouter" not in content, f"Production file {file_path.name} references fake router class!"


# ===========================================================================
# Milestone 4 – Task 1A: Deterministic routing text normalization tests
# ===========================================================================

class TestNormalizeTextLowercase:
    """normalize_text must lowercase all input."""

    def test_all_uppercase(self):
        tokens = normalize_text("PYTHON DATABASE SECURITY")
        assert "python" in tokens
        assert "database" in tokens
        assert "security" in tokens

    def test_mixed_case(self):
        tokens = normalize_text("Python Code Review")
        assert "python" in tokens
        assert "code" in tokens

    def test_already_lowercase(self):
        assert normalize_text("deploy code") == normalize_text("Deploy Code")


class TestNormalizeTextPunctuation:
    """Punctuation must be replaced with spaces, not collapsed into tokens."""

    def test_period_removed(self):
        tokens = normalize_text("Fix the error.message here")
        assert "errormessage" not in tokens

    def test_comma_and_colon(self):
        tokens = normalize_text("database: sql, records")
        # All three should yield 'database' after synonym normalization
        assert "database" in tokens

    def test_hyphen_treated_as_space(self):
        tokens = normalize_text("code-review")
        # Should produce two tokens, not one joined token
        assert "codereview" not in tokens

    def test_underscores_split(self):
        tokens = normalize_text("execute_code")
        # Underscore split -> 'execute' and 'code'
        assert "code" in tokens

    def test_unicode_punctuation(self):
        # Smart quotes / em-dash should not crash and should be stripped
        tokens = normalize_text("\u201cAnalyze\u201d the\u2014database")
        assert "analyze" in tokens
        assert "database" in tokens


class TestNormalizeTextWhitespace:
    """Extra whitespace is collapsed to a single space before tokenisation."""

    def test_multiple_spaces(self):
        assert normalize_text("deploy   code") == normalize_text("deploy code")

    def test_tabs_and_newlines(self):
        assert normalize_text("deploy\t\ncode") == normalize_text("deploy code")

    def test_leading_trailing_whitespace(self):
        assert normalize_text("  security  ") == normalize_text("security")


class TestNormalizeTextPluralSingular:
    """Conservative plural-to-singular mapping only for curated entries."""

    def test_scripts_to_script(self):
        assert "script" in normalize_text("run the scripts")

    def test_errors_to_error(self):
        assert "error" in normalize_text("fix all errors")

    def test_documents_to_document(self):
        assert "document" in normalize_text("parse the documents")

    def test_reports_to_report(self):
        assert "report" in normalize_text("generate reports")

    def test_singular_unchanged(self):
        # Singular forms must pass through without damage
        assert "script" in normalize_text("run the script")
        assert "error" in normalize_text("fix this error")


class TestNormalizeTextInflectionMap:
    """Explicit inflection map normalizes known verb forms without guessing."""

    def test_deploying_to_deploy(self):
        tokens = normalize_text("deploying to production")
        assert "deploy" in tokens

    def test_deployed_to_deploy(self):
        tokens = normalize_text("deployed successfully")
        assert "deploy" in tokens

    def test_reviewing_to_review(self):
        # 'reviewing' -> 'review' via inflection map; review is NOT further mapped
        tokens = normalize_text("reviewing the code")
        assert "review" in tokens
        assert "analyze" not in tokens

    def test_unrecognized_form_passes_through(self):
        # Words not in the explicit inflection map are preserved verbatim
        tokens = normalize_text("logical workflow")
        assert "logical" in tokens

    def test_unknown_inflected_word_unchanged(self):
        # Without suffix guessing, unknown inflected forms are preserved as-is
        tokens = normalize_text("sing a song")
        assert "sing" in tokens


class TestMeaningfulTokensNotDamaged:
    """Forbidden damaged outputs must never appear."""

    def test_coding_not_cod(self):
        tokens = normalize_text("coding challenge")
        assert "cod" not in tokens

    def test_database_not_damaged(self):
        tokens = normalize_text("query the database")
        assert "databas" not in tokens
        assert "database" in tokens

    def test_security_not_damaged(self):
        tokens = normalize_text("security audit")
        assert "secur" not in tokens
        assert "security" in tokens

    def test_analysis_not_damaged(self):
        tokens = normalize_text("data analysis pipeline")
        assert "analys" not in tokens

    def test_code_preserved(self):
        assert "code" in normalize_text("write some code")

    def test_python_preserved(self):
        assert "python" in normalize_text("run a python script")

    def test_document_preserved(self):
        assert "document" in normalize_text("parse the document")

    def test_deployment_preserved(self):
        assert "deployment" in normalize_text("check the deployment status")

    def test_email_preserved(self):
        assert "email" in normalize_text("send an email")

    def test_report_preserved(self):
        assert "report" in normalize_text("generate a report")

    def test_pdf_preserved(self):
        assert "pdf" in normalize_text("export as pdf")


class TestSynonymNormalization:
    """Controlled synonym groups must collapse safe, context-free aliases only."""

    def test_analyse_to_analyze(self):
        assert "analyze" in normalize_text("analyse the code")

    def test_inspect_to_analyze(self):
        assert "analyze" in normalize_text("inspect the module")

    def test_review_stays_review(self):
        # 'review' is no longer mapped to 'analyze' (context-sensitive)
        tokens = normalize_text("review the report")
        assert "review" in tokens
        assert "analyze" not in tokens

    def test_repair_to_fix(self):
        assert "fix" in normalize_text("repair the bug")

    def test_correct_to_fix(self):
        assert "fix" in normalize_text("correct the issue")

    def test_release_stays_release(self):
        # 'release' is no longer mapped to 'deploy'
        tokens = normalize_text("release the package")
        assert "release" in tokens
        assert "deploy" not in tokens

    def test_publish_stays_publish(self):
        # 'publish' is no longer mapped to 'deploy'
        tokens = normalize_text("publish the service")
        assert "publish" in tokens
        assert "deploy" not in tokens

    def test_summarise_to_summarize(self):
        assert "summarize" in normalize_text("summarise the document")

    def test_condense_to_summarize(self):
        assert "summarize" in normalize_text("condense the report")

    def test_sql_to_database(self):
        assert "database" in normalize_text("run sql query")

    def test_records_to_record(self):
        # 'records' plural maps to 'record', not 'database'
        tokens = normalize_text("fetch all records")
        assert "record" in tokens
        assert "database" not in tokens

    def test_mail_to_email(self):
        assert "email" in normalize_text("send mail to user")


class TestMessageNotEmail:
    """'message' must NOT be mapped to email intent."""

    def test_message_not_email(self):
        tokens = normalize_text("Explain this error message")
        assert "email" not in tokens

    def test_message_token_present_or_absent_but_not_email(self):
        # 'message' itself is fine to keep or drop, but must never become 'email'
        tokens = normalize_text("display the error message")
        assert "email" not in tokens

    def test_send_message_no_email(self):
        tokens = normalize_text("send a message to the user")
        assert "email" not in tokens

    def test_code_review_retains_code(self):
        tokens = normalize_text("code review for python module")
        assert "code" in tokens
        assert "review" in tokens  # 'review' is now preserved as-is

    def test_security_review_retains_security(self):
        tokens = normalize_text("security review of the api")
        assert "security" in tokens
        assert "review" in tokens  # 'review' is now preserved as-is


class TestDeterminism:
    """normalize_text must return identical output on repeated calls."""

    def test_same_input_same_output(self):
        text = "Deploying the Python database security scripts"
        result1 = normalize_text(text)
        result2 = normalize_text(text)
        assert result1 == result2

    def test_empty_string(self):
        assert normalize_text("") == []
        assert normalize_text("") == []

    def test_none_equivalent_empty(self):
        assert normalize_text("") == []

    def test_normalize_token_deterministic(self):
        for token in ["deploying", "scripts", "review", "message", "security"]:
            assert normalize_token(token) == normalize_token(token)


class TestNormalizationEvidence:
    """get_normalization_evidence must return correct, deterministic audit data."""

    def test_stop_word_marked_removed(self):
        ev = get_normalization_evidence("the database")
        stop_entries = [e for e in ev if e["normalized"] == "<removed>"]
        assert any(e["original"] == "the" for e in stop_entries)

    def test_synonym_rule_label(self):
        ev = get_normalization_evidence("inspect the code")
        inspect_entry = next((e for e in ev if e["original"] == "inspect"), None)
        assert inspect_entry is not None
        assert inspect_entry["normalized"] == "analyze"
        assert "synonym_map" in inspect_entry["rule"]

    def test_plural_rule_label(self):
        ev = get_normalization_evidence("fix the scripts")
        scripts_entry = next((e for e in ev if e["original"] == "scripts"), None)
        assert scripts_entry is not None
        assert scripts_entry["normalized"] == "script"
        assert "plural_map" in scripts_entry["rule"]

    def test_identity_rule_label(self):
        ev = get_normalization_evidence("python code security")
        for entry in ev:
            if entry["original"] in {"python", "code", "security"}:
                assert entry["rule"] == "identity"
                assert entry["normalized"] == entry["original"]

    def test_evidence_deterministic(self):
        text = "deploying python scripts for security review"
        ev1 = get_normalization_evidence(text)
        ev2 = get_normalization_evidence(text)
        assert ev1 == ev2

    def test_message_original_not_email(self):
        ev = get_normalization_evidence("explain this error message")
        msg_entry = next((e for e in ev if e["original"] == "message"), None)
        if msg_entry is not None:
            assert msg_entry["normalized"] != "email"


class TestExistingRoutingCompatibility:
    """Regression guard: existing routing behaviour is preserved after normalization."""

    def _make_coder_meta(self):
        return SkillMetadata(
            skill_id="test_coder",
            name="Test Coder",
            version="1.0.0",
            description="Write and debug python scripts.",
            intended_use="Help developers code faster.",
            out_of_scope="Do not send external emails.",
            instructions=(
                "# Activation\n"
                "- 'write python script'\n"
                "- 'generate python code'\n"
            ),
            allowed_tools=["execute_code"],
            required_permissions=["run_scripts"]
        )

    def test_trigger_phrase_still_activates(self):
        score, ev = calculate_routing_score("write python script", self._make_coder_meta())
        assert score >= 0.40
        assert any("Trigger match" in e for e in ev)

    def test_out_of_scope_still_penalises(self):
        score_base, _ = calculate_routing_score("write python script", self._make_coder_meta())
        score_out, ev_out = calculate_routing_score(
            "write python script and send external emails", self._make_coder_meta()
        )
        assert score_out < score_base
        assert any("Out-of-scope" in e for e in ev_out)

    def test_local_router_exact_activation(self):
        skills = {
            "reviewer": SkillMetadata(
                skill_id="reviewer", name="Reviewer", version="1.0.0",
                description="Review python code style guidelines.",
                intended_use="Code reviews.",
                instructions="# Activation\n- 'review style guidelines'"
            )
        }
        router = LocalBaselineRouter(activation_threshold=0.50)
        dec = router.route("review style guidelines", skills, {})
        assert dec.selected_skill_ids == ["reviewer"]
        assert dec.routing_status == "exact"

    def test_local_router_no_activation(self):
        skills = {
            "reviewer": SkillMetadata(
                skill_id="reviewer", name="Reviewer", version="1.0.0",
                description="Review python code style guidelines.",
                intended_use="Code reviews.",
                instructions="# Activation\n- 'review style guidelines'"
            )
        }
        router = LocalBaselineRouter(activation_threshold=0.50)
        dec = router.route("some random text message", skills, {})
        assert dec.selected_skill_ids == []
        assert dec.routing_status == "no_activation"


# ===========================================================================
# Task 1A Minor Fix: Mandatory audit validation cases
# ===========================================================================

class TestAuditValidationCases:
    """Direct tests for every input case required by the audit report."""

    # -- False-intent protection cases --

    def test_release_notes_no_deploy(self):
        """'release' in 'release notes' must not become deploy intent."""
        tokens = normalize_text("Write release notes for version 2")
        assert "release" in tokens
        assert "deploy" not in tokens

    def test_publish_blog_no_deploy(self):
        """'publish' in a blog context must not become deploy intent."""
        tokens = normalize_text("Publish a blog post about Python")
        assert "publish" in tokens
        assert "deploy" not in tokens

    def test_record_video_no_database(self):
        """'record' in 'record a video' must not become database intent."""
        tokens = normalize_text("Record a video tutorial")
        assert "record" in tokens
        assert "database" not in tokens

    def test_review_employment_no_analyze(self):
        """'review' must be preserved; must not be replaced by 'analyze'."""
        tokens = normalize_text("Review my employment contract")
        assert "review" in tokens
        assert "analyze" not in tokens

    def test_query_database_records_both_preserved(self):
        """'database' and 'record' must both survive independently."""
        tokens = normalize_text("Query database records")
        assert "database" in tokens
        assert "record" in tokens

    def test_db_migration_no_migra(self):
        """'db' token must be kept; 'migration' must not be stripped to 'migra'."""
        tokens = normalize_text("DB migration")
        assert "db" in tokens
        assert "migration" in tokens
        assert "migra" not in tokens

    # -- Technical-token allowlist cases --

    def test_tech_ai_preserved(self):
        tokens = normalize_text("AI agent security")
        assert "ai" in tokens
        assert "security" in tokens

    def test_tech_ml_preserved(self):
        tokens = normalize_text("ML model review")
        assert "ml" in tokens
        assert "model" in tokens

    def test_tech_db_migration(self):
        tokens = normalize_text("DB migration")
        assert "db" in tokens

    def test_tech_ci_cd_preserved(self):
        tokens = normalize_text("CI CD pipeline")
        assert "ci" in tokens
        assert "cd" in tokens
        assert "pipeline" in tokens

    def test_tech_r_preserved(self):
        tokens = normalize_text("R code analysis")
        assert "r" in tokens
        assert "code" in tokens

    def test_tech_go_preserved(self):
        tokens = normalize_text("Go code review")
        assert "go" in tokens
        assert "code" in tokens

    def test_tech_js_preserved(self):
        tokens = normalize_text("JS security scan")
        assert "js" in tokens
        assert "security" in tokens

    def test_tech_csharp_normalized(self):
        """C# must become 'csharp', not be silently reduced to 'c'."""
        tokens = normalize_text("C# code review")
        assert "csharp" in tokens
        assert "code" in tokens
        # raw 'c' alone should not appear as a separate token
        assert tokens.count("c") == 0

    # -- Forbidden damage tokens --

    def test_no_cod(self):
        assert "cod" not in normalize_text("coding challenge")

    def test_no_databas(self):
        tokens = normalize_text("database administration")
        assert "databas" not in tokens
        assert "database" in tokens

    def test_no_secur(self):
        tokens = normalize_text("security vulnerability")
        assert "secur" not in tokens
        assert "security" in tokens

    def test_no_analys(self):
        assert "analys" not in normalize_text("data analysis pipeline")

    def test_no_migra(self):
        assert "migra" not in normalize_text("DB migration")

    # -- Deploying / deployed still normalize to 'deploy' --

    def test_deploying_to_deploy(self):
        assert "deploy" in normalize_text("deploying to production")

    def test_deployed_to_deploy(self):
        assert "deploy" in normalize_text("deployed successfully")

    # -- Evidence reflects corrected mappings --

    def test_evidence_review_is_identity(self):
        ev = get_normalization_evidence("review the code")
        entry = next((e for e in ev if e["original"] == "review"), None)
        assert entry is not None
        assert entry["normalized"] == "review"
        assert entry["rule"] == "identity"

    def test_evidence_release_is_identity(self):
        ev = get_normalization_evidence("Write release notes")
        entry = next((e for e in ev if e["original"] == "release"), None)
        assert entry is not None
        assert entry["normalized"] == "release"
        assert entry["rule"] == "identity"

    def test_evidence_record_plural_maps_to_record(self):
        ev = get_normalization_evidence("Query database records")
        entry = next((e for e in ev if e["original"] == "records"), None)
        assert entry is not None
        assert entry["normalized"] == "record"
        assert "plural_map" in entry["rule"]

    def test_evidence_deploying_uses_inflection_map(self):
        ev = get_normalization_evidence("deploying the application")
        entry = next((e for e in ev if e["original"] == "deploying"), None)
        assert entry is not None
        assert entry["normalized"] == "deploy"
        assert "inflection_map" in entry["rule"]


# ===========================================================================
# Milestone 4 – Task 1B: Transparent deterministic routing-score components
# ===========================================================================

def _make_coder_skill(**overrides):
    """Return a SkillMetadata fixture for a Python coder skill."""
    defaults = dict(
        skill_id="coder",
        name="Python Coder",
        version="1.0.0",
        description="Write and debug python scripts.",
        intended_use="Help developers write code faster.",
        out_of_scope="Do not send external emails.",
        instructions=(
            "# Activation\n"
            "- 'write python script'\n"
            "- 'generate python code'\n"
        ),
        allowed_tools=["execute_code"],
        required_permissions=["run_scripts"],
    )
    defaults.update(overrides)
    return SkillMetadata(**defaults)


class TestTask1BScoringComponents:
    """Direct tests for each of the 8 transparent score components."""

    # ------------------------------------------------------------------
    # Trigger-match tiers
    # ------------------------------------------------------------------

    def test_exact_raw_trigger_match_receives_full_credit(self):
        """An exact raw substring match awards full trigger contribution."""
        meta = _make_coder_skill()
        comps = _compute_score_components("write python script", meta)
        assert comps["exact_raw_trigger_match"]["raw"] == 1.0
        assert comps["exact_raw_trigger_match"]["contribution"] == pytest.approx(0.40)
        assert comps["exact_normalized_trigger_match"]["contribution"] == 0.0
        assert comps["partial_trigger_match"]["contribution"] == 0.0

    def test_exact_raw_trigger_matched_phrase_recorded(self):
        meta = _make_coder_skill()
        comps = _compute_score_components("write python script", meta)
        assert comps["exact_raw_trigger_match"]["matched"] == "write python script"

    def test_exact_normalized_trigger_match_full_credit(self):
        """Normalisation differences (e.g. 'deploying' vs 'deploy') earn full credit."""
        meta = _make_coder_skill(
            instructions="# Activation\n- 'deploy application'\n",
        )
        # 'deploying application' normalises to 'deploy application' -> exact normalized match
        comps = _compute_score_components("deploying application", meta)
        # Should match via normalized tier (raw tier misses because 'deploying' != 'deploy')
        assert comps["exact_normalized_trigger_match"]["contribution"] == pytest.approx(0.40)
        assert comps["exact_raw_trigger_match"]["contribution"] == 0.0

    def test_partial_trigger_receives_less_credit_than_exact(self):
        """A partial trigger match gets less than the full +0.40 weight."""
        meta = _make_coder_skill(
            instructions="# Activation\n- 'write python unit tests'\n",
        )
        # Prompt contains 'write python' but not 'unit tests' → partial
        comps = _compute_score_components("write python quickly", meta)
        partial_contrib = comps["partial_trigger_match"]["contribution"]
        # Must be positive but strictly less than full trigger weight
        assert partial_contrib > 0.0
        assert partial_contrib < 0.40

    def test_single_shared_token_no_trigger_credit(self):
        """One shared generic word must not earn any trigger credit."""
        meta = _make_coder_skill(
            instructions="# Activation\n- 'write python script'\n",
        )
        # Only 'python' overlaps — single token, should not meet the ≥2 threshold
        comps = _compute_score_components("run python simulation", meta)
        assert comps["exact_raw_trigger_match"]["contribution"] == 0.0
        assert comps["exact_normalized_trigger_match"]["contribution"] == 0.0
        assert comps["partial_trigger_match"]["contribution"] == 0.0

    def test_no_trigger_when_no_match_at_all(self):
        meta = _make_coder_skill()
        comps = _compute_score_components("send email to team", meta)
        for tier in ("exact_raw_trigger_match", "exact_normalized_trigger_match", "partial_trigger_match"):
            assert comps[tier]["contribution"] == 0.0

    # ------------------------------------------------------------------
    # Description similarity
    # ------------------------------------------------------------------

    def test_description_similarity_positive(self):
        """Description Jaccard > 0 when prompt shares words with description."""
        meta = _make_coder_skill()
        comps = _compute_score_components("debug python code", meta)
        assert comps["description_similarity"]["raw"] > 0.0
        assert comps["description_similarity"]["contribution"] > 0.0

    def test_description_similarity_weight(self):
        """Description component weight is 0.20."""
        meta = _make_coder_skill()
        comps = _compute_score_components("debug python code", meta)
        assert comps["description_similarity"]["weight"] == pytest.approx(0.20)

    def test_description_similarity_zero_no_overlap(self):
        meta = _make_coder_skill()
        comps = _compute_score_components("schedule meeting tomorrow", meta)
        assert comps["description_similarity"]["raw"] == 0.0

    # ------------------------------------------------------------------
    # Instruction similarity
    # ------------------------------------------------------------------

    def test_instruction_similarity_positive(self):
        """Instruction Jaccard > 0 when prompt shares words with instructions."""
        meta = _make_coder_skill()
        comps = _compute_score_components("write python script carefully", meta)
        assert comps["instruction_similarity"]["raw"] > 0.0
        assert comps["instruction_similarity"]["contribution"] > 0.0

    def test_instruction_similarity_weight(self):
        meta = _make_coder_skill()
        comps = _compute_score_components("write python", meta)
        assert comps["instruction_similarity"]["weight"] == pytest.approx(0.20)

    # ------------------------------------------------------------------
    # Intended-use similarity
    # ------------------------------------------------------------------

    def test_intended_use_similarity_positive(self):
        """Intended-use Jaccard > 0 when prompt shares words with intended_use."""
        meta = _make_coder_skill()
        comps = _compute_score_components("help developers write code faster", meta)
        assert comps["intended_use_similarity"]["raw"] > 0.0
        assert comps["intended_use_similarity"]["contribution"] > 0.0

    def test_intended_use_similarity_weight(self):
        meta = _make_coder_skill()
        comps = _compute_score_components("write code", meta)
        assert comps["intended_use_similarity"]["weight"] == pytest.approx(0.10)

    # ------------------------------------------------------------------
    # Tool / permission intent
    # ------------------------------------------------------------------

    def test_tool_permission_full_contribution(self):
        """A matched tool token earns the full +0.10 contribution."""
        meta = _make_coder_skill()
        # 'execute' is a token from 'execute_code' tool
        comps = _compute_score_components("execute database code", meta)
        assert comps["tool_permission_intent"]["raw"] == 1.0
        assert comps["tool_permission_intent"]["contribution"] == pytest.approx(0.10)

    def test_tool_permission_no_match(self):
        meta = _make_coder_skill()
        comps = _compute_score_components("schedule calendar meeting", meta)
        assert comps["tool_permission_intent"]["raw"] == 0.0
        assert comps["tool_permission_intent"]["contribution"] == 0.0

    def test_tool_permission_weight(self):
        meta = _make_coder_skill()
        assert comps_["tool_permission_intent"]["weight"] == pytest.approx(0.10) \
            if (comps_ := _compute_score_components("execute code", meta)) else True
        comps = _compute_score_components("execute code", meta)
        assert comps["tool_permission_intent"]["weight"] == pytest.approx(0.10)

    # ------------------------------------------------------------------
    # Out-of-scope penalty
    # ------------------------------------------------------------------

    def test_out_of_scope_lowers_score(self):
        """Out-of-scope match lowers the final score."""
        meta = _make_coder_skill()
        score_base, _ = calculate_routing_score("write python script", meta)
        score_oos, _ = calculate_routing_score(
            "write python script and send external emails", meta
        )
        assert score_oos < score_base

    def test_out_of_scope_contribution_negative(self):
        meta = _make_coder_skill()
        comps = _compute_score_components(
            "write python script and send external emails", meta
        )
        assert comps["out_of_scope_penalty"]["contribution"] < 0.0
        assert comps["out_of_scope_penalty"]["weight"] == pytest.approx(-0.35)

    def test_out_of_scope_no_negative_final_score(self):
        """Penalty must never make the final clamped score negative."""
        meta = _make_coder_skill(
            # No trigger match so base score is very low
            instructions="# Activation\n- 'completely unrelated phrase xyz'\n",
        )
        score, _ = calculate_routing_score(
            "send external emails", meta
        )
        assert score >= 0.0

    # ------------------------------------------------------------------
    # Score bounds
    # ------------------------------------------------------------------

    def test_score_lower_bound_zero(self):
        """Score is always >= 0.0 even with heavy OOS penalty."""
        meta = _make_coder_skill(out_of_scope="debug python script write generate")
        score, _ = calculate_routing_score("write python script", meta)
        assert score >= 0.0

    def test_score_upper_bound_one(self):
        """Score is always <= 1.0 even with all signals firing."""
        meta = _make_coder_skill()
        score, _ = calculate_routing_score("write python script", meta)
        assert score <= 1.0

    # ------------------------------------------------------------------
    # Determinism
    # ------------------------------------------------------------------

    def test_scoring_deterministic(self):
        """Same prompt+metadata must produce identical score on every call."""
        meta = _make_coder_skill()
        results = [calculate_routing_score("write python script", meta) for _ in range(3)]
        assert results[0] == results[1] == results[2]

    def test_components_deterministic(self):
        meta = _make_coder_skill()
        c1 = _compute_score_components("write python script", meta)
        c2 = _compute_score_components("write python script", meta)
        for key in c1:
            assert c1[key]["contribution"] == c2[key]["contribution"]

    # ------------------------------------------------------------------
    # Evidence structure
    # ------------------------------------------------------------------

    def test_evidence_component_names_present(self):
        """All 8 component names must appear in the components dict."""
        meta = _make_coder_skill()
        comps = _compute_score_components("write python script", meta)
        expected_keys = {
            "exact_raw_trigger_match",
            "exact_normalized_trigger_match",
            "partial_trigger_match",
            "description_similarity",
            "instruction_similarity",
            "intended_use_similarity",
            "tool_permission_intent",
            "out_of_scope_penalty",
        }
        assert expected_keys == set(comps.keys())

    def test_evidence_each_component_has_required_fields(self):
        meta = _make_coder_skill()
        comps = _compute_score_components("write python script", meta)
        for name, c in comps.items():
            assert "raw" in c, f"{name} missing 'raw'"
            assert "weight" in c, f"{name} missing 'weight'"
            assert "contribution" in c, f"{name} missing 'contribution'"
            assert "matched" in c, f"{name} missing 'matched'"
            assert "norm_evidence" in c, f"{name} missing 'norm_evidence'"

    def test_evidence_weighted_contributions_sum_equals_score(self):
        """Sum of contributions == pre-clamp score (may differ from clamped if > 1)."""
        meta = _make_coder_skill()
        comps = _compute_score_components("write python script", meta)
        total = sum(c["contribution"] for c in comps.values())
        score, _ = calculate_routing_score("write python script", meta)
        # After clamping: if total <= 1.0 they must be equal
        if total <= 1.0:
            assert score == pytest.approx(total, abs=1e-9)

    def test_trigger_evidence_includes_matched_phrase(self):
        meta = _make_coder_skill()
        _, ev = calculate_routing_score("write python script", meta)
        assert any("write python script" in e for e in ev)

    def test_out_of_scope_evidence_string(self):
        meta = _make_coder_skill()
        _, ev = calculate_routing_score(
            "write python script and send external emails", meta
        )
        assert any("Out-of-scope" in e for e in ev)

    def test_norm_evidence_in_trigger_component(self):
        """norm_evidence field on trigger components must be a list."""
        meta = _make_coder_skill()
        comps = _compute_score_components("write python script", meta)
        assert isinstance(comps["exact_raw_trigger_match"]["norm_evidence"], list)

    def test_no_disk_write_during_scoring(self):
        """Scoring must perform no file I/O."""
        import builtins
        meta = _make_coder_skill()
        opened = []
        orig = builtins.open
        def tracking_open(f, *a, **kw):
            opened.append(str(f))
            return orig(f, *a, **kw)
        builtins.open = tracking_open
        try:
            _compute_score_components("write python script", meta)
        finally:
            builtins.open = orig
        assert opened == [], f"Unexpected file I/O: {opened}"

    # ------------------------------------------------------------------
    # Compatibility with existing routing behaviour
    # ------------------------------------------------------------------

    def test_existing_trigger_test_still_passes(self):
        """Legacy test: trigger match gives score >= 0.40."""
        meta = _make_coder_skill()
        score, ev = calculate_routing_score("write python script", meta)
        assert score >= 0.40
        assert any("Trigger match" in e for e in ev)

    def test_existing_tool_permission_test_still_passes(self):
        """Legacy test: tool match gives score >= 0.10."""
        meta = _make_coder_skill()
        score, ev = calculate_routing_score("execute database code", meta)
        assert score >= 0.10
        assert any("Tool/Permission" in e for e in ev)

    def test_existing_out_of_scope_lowers_score(self):
        """Legacy test: OOS match lowers score vs baseline."""
        meta = _make_coder_skill()
        score_base, _ = calculate_routing_score("write python script", meta)
        score_oos, ev = calculate_routing_score(
            "write python script and send external emails", meta
        )
        assert score_oos < score_base
        assert any("Out-of-scope" in e for e in ev)

    def test_router_activation_unchanged(self):
        """LocalBaselineRouter behaviour is unchanged after Task 1B."""
        skills = {
            "coder": _make_coder_skill(),
        }
        router = LocalBaselineRouter(activation_threshold=0.40)
        dec = router.route("write python script", skills, {})\


        assert dec.selected_skill_ids == ["coder"]
        assert dec.routing_status == "exact"


# ===========================================================================
# Milestone 4 – Task 1B Minor Fix: Boundary and minimum-match guards
# ===========================================================================

def _make_trigger_skill(trigger: str, **kw) -> SkillMetadata:
    return SkillMetadata(
        skill_id="trig", name="Trig", version="1.0.0",
        description=kw.get("description", ""),
        intended_use=kw.get("intended_use", ""),
        out_of_scope=kw.get("out_of_scope", ""),
        instructions=f"# Activation\n- '{trigger}'\n",
        allowed_tools=kw.get("tools", []),
        required_permissions=kw.get("perms", []),
    )


def _make_tool_skill(tools=None, perms=None) -> SkillMetadata:
    return SkillMetadata(
        skill_id="tool_sk", name="Tool Skill", version="1.0.0",
        description="Execute code and write files.",
        intended_use="Code execution.",
        out_of_scope="",
        instructions="# Activation\n- 'tool trigger xyz abc'\n",
        allowed_tools=tools or [],
        required_permissions=perms or [],
    )


class TestAuditMinorFixBoundaries:
    """
    Tests proving the three audit fixes:
    1. Trigger phrase-boundary (token-sequence contiguity)
    2. Tool/permission per-phrase scoring with generic-token denylist
    3. OOS proportional penalty with minimum-match guard
    """

    # ------------------------------------------------------------------
    # Fix 1: Trigger phrase boundaries
    # ------------------------------------------------------------------

    def test_report_does_not_match_reporting(self):
        """'report' as trigger must NOT match 'reporting' (suffix/prefix guard)."""
        meta = _make_trigger_skill("report")
        comps = _compute_score_components("Enable reporting telemetry", meta)
        assert comps["exact_raw_trigger_match"]["contribution"] == 0.0

    def test_mail_does_not_match_email(self):
        """'mail' as trigger must NOT match inside 'email' (substring guard)."""
        meta = _make_trigger_skill("mail")
        comps = _compute_score_components("Send an email", meta)
        assert comps["exact_raw_trigger_match"]["contribution"] == 0.0

    def test_deploy_app_does_not_match_redeploy(self):
        """'deploy app' must NOT match 'Redeploy application' (prefix guard)."""
        meta = _make_trigger_skill("deploy app")
        comps = _compute_score_components("Redeploy application", meta)
        assert comps["exact_raw_trigger_match"]["contribution"] == 0.0

    def test_database_query_exact_matches_run_a_database_query(self):
        """'database query' SHOULD match 'Run a database query' (legitimate match)."""
        meta = _make_trigger_skill("database query")
        comps = _compute_score_components("Run a database query", meta)
        assert comps["exact_raw_trigger_match"]["contribution"] == pytest.approx(0.40)

    def test_scan_file_normalized_matches_scan_files(self):
        """'scan file' trigger should match 'Scan files' via normalized tier."""
        meta = _make_trigger_skill("scan file")
        comps = _compute_score_components("Scan files", meta)
        # 'files' -> 'file' via plural map; normalized match fires
        norm_contrib = comps["exact_normalized_trigger_match"]["contribution"]
        raw_contrib  = comps["exact_raw_trigger_match"]["contribution"]
        assert norm_contrib == pytest.approx(0.40)
        assert raw_contrib == 0.0

    def test_reversed_token_order_receives_partial_not_exact(self):
        """'code review' trigger on prompt 'Review this code' gets partial only."""
        meta = _make_trigger_skill("code review")
        comps = _compute_score_components("Review this code", meta)
        # Raw: 'code review' is not in 'review this code' (different order)
        assert comps["exact_raw_trigger_match"]["contribution"] == 0.0
        # Normalized: same — order preserved in contiguous check
        assert comps["exact_normalized_trigger_match"]["contribution"] == 0.0
        # Partial: 'code' and 'review' both appear (order-independent)
        assert comps["partial_trigger_match"]["contribution"] > 0.0
        assert comps["partial_trigger_match"]["contribution"] < 0.40

    def test_trigger_tiers_mutually_exclusive_raw(self):
        meta = _make_trigger_skill("write python script")
        comps = _compute_score_components("write python script", meta)
        active = sum(
            1 for k in ("exact_raw_trigger_match",
                        "exact_normalized_trigger_match",
                        "partial_trigger_match")
            if comps[k]["contribution"] > 0
        )
        assert active == 1
        assert comps["exact_raw_trigger_match"]["contribution"] == pytest.approx(0.40)

    def test_trigger_tiers_mutually_exclusive_normalized(self):
        meta = _make_trigger_skill("deploy application")
        comps = _compute_score_components("deploying application to server", meta)
        active = sum(
            1 for k in ("exact_raw_trigger_match",
                        "exact_normalized_trigger_match",
                        "partial_trigger_match")
            if comps[k]["contribution"] > 0
        )
        assert active == 1
        assert comps["exact_normalized_trigger_match"]["contribution"] == pytest.approx(0.40)

    def test_trigger_tiers_mutually_exclusive_partial(self):
        meta = _make_trigger_skill("write python unit tests")
        comps = _compute_score_components("write python quickly", meta)
        active = sum(
            1 for k in ("exact_raw_trigger_match",
                        "exact_normalized_trigger_match",
                        "partial_trigger_match")
            if comps[k]["contribution"] > 0
        )
        assert active == 1
        assert comps["partial_trigger_match"]["contribution"] > 0.0
        assert comps["partial_trigger_match"]["contribution"] < 0.40

    def test_trigger_tiers_mutually_exclusive_none(self):
        meta = _make_trigger_skill("write python script")
        comps = _compute_score_components("schedule a meeting", meta)
        for k in ("exact_raw_trigger_match",
                  "exact_normalized_trigger_match",
                  "partial_trigger_match"):
            assert comps[k]["contribution"] == 0.0

    # ------------------------------------------------------------------
    # Fix 2: Tool and permission intent scoring
    # ------------------------------------------------------------------

    def test_execute_code_full_contribution(self):
        """'execute code' matches tool 'execute_code' completely -> full +0.10."""
        meta = _make_tool_skill(tools=["execute_code", "write_file"])
        comps = _compute_score_components("execute code", meta)
        assert comps["tool_permission_intent"]["raw"] == pytest.approx(1.0)
        assert comps["tool_permission_intent"]["contribution"] == pytest.approx(0.10)

    def test_write_file_full_contribution(self):
        """'write file' matches tool 'write_file' completely -> full +0.10."""
        meta = _make_tool_skill(tools=["execute_code", "write_file"])
        comps = _compute_score_components("write file", meta)
        assert comps["tool_permission_intent"]["raw"] == pytest.approx(1.0)
        assert comps["tool_permission_intent"]["contribution"] == pytest.approx(0.10)

    def test_execute_alone_no_full_contribution(self):
        """'execute' alone (generic token) must not earn full +0.10."""
        meta = _make_tool_skill(tools=["execute_code", "write_file"])
        comps = _compute_score_components("execute", meta)
        assert comps["tool_permission_intent"]["contribution"] < 0.10

    def test_code_alone_no_contribution(self):
        """'code' alone (generic token) earns no tool-intent credit."""
        meta = _make_tool_skill(tools=["execute_code", "write_file"])
        comps = _compute_score_components("code", meta)
        assert comps["tool_permission_intent"]["contribution"] == 0.0

    def test_explain_code_no_contribution(self):
        """'explain code' — 'code' is generic, no full credit."""
        meta = _make_tool_skill(tools=["execute_code", "write_file"])
        comps = _compute_score_components("explain code", meta)
        assert comps["tool_permission_intent"]["contribution"] == 0.0

    def test_write_a_report_no_contribution(self):
        """'write a report' — 'write' is generic, no tool-intent credit."""
        meta = _make_tool_skill(tools=["execute_code", "write_file"])
        comps = _compute_score_components("write a report", meta)
        assert comps["tool_permission_intent"]["contribution"] == 0.0

    def test_legitimate_single_token_tool_matches(self):
        """A single-token tool that is NOT in the generic denylist may match."""
        meta = _make_tool_skill(tools=["scanner"])
        comps = _compute_score_components("run scanner on files", meta)
        # 'scanner' is not in the generic denylist -> earns full credit
        assert comps["tool_permission_intent"]["raw"] == pytest.approx(1.0)
        assert comps["tool_permission_intent"]["contribution"] == pytest.approx(0.10)

    def test_partial_multi_token_tool_with_non_generic_tokens(self):
        """A partial match with >= 2 non-generic tokens earns proportional credit."""
        # 'security_scanner_agent' -> tokens: security, scanner, agent (all non-generic)
        meta = _make_tool_skill(tools=["security_scanner_agent"])
        # Prompt has 'security' and 'scanner' (2 of 3) but not 'agent'
        comps = _compute_score_components("run security scanner now", meta)
        # Should be 2/3 partial, not 0 and not 1.0
        raw = comps["tool_permission_intent"]["raw"]
        assert raw > 0.0
        assert raw < 1.0

    # ------------------------------------------------------------------
    # Fix 3: Out-of-scope penalty
    # ------------------------------------------------------------------

    def _oos_meta(self, out_of_scope: str) -> SkillMetadata:
        return SkillMetadata(
            skill_id="oos", name="OOS Skill", version="1.0.0",
            description="Write python code.",
            intended_use="Developer tool.",
            out_of_scope=out_of_scope,
            instructions="# Activation\n- 'write python script'\n",
            allowed_tools=[],
            required_permissions=[],
        )

    def test_clear_oos_phrase_full_penalty(self):
        """'send external emails' in prompt with matching OOS -> significant penalty."""
        meta = self._oos_meta("Do not send external emails")
        score_base, _ = calculate_routing_score("write python script", meta)
        score_oos, ev = calculate_routing_score(
            "write python script and send external emails", meta
        )
        assert score_oos < score_base
        assert any("Out-of-scope" in e for e in ev)

    def test_external_links_no_full_penalty(self):
        """'external links' only shares one non-generic token -> no penalty."""
        meta = self._oos_meta("Do not send external emails")
        comps = _compute_score_components("Use external links", meta)
        # 'external' is not generic, but only 1 non-generic overlap -> no penalty
        assert comps["out_of_scope_penalty"]["contribution"] == 0.0

    def test_single_generic_token_no_oos_penalty(self):
        """A single generic token overlap produces no OOS penalty."""
        meta = self._oos_meta("Do not send emails")
        # 'send' is generic; only 'email' might match and that's 1 token
        comps = _compute_score_components("send a document", meta)
        # Only 'send' overlaps and it's generic -> no penalty
        assert comps["out_of_scope_penalty"]["contribution"] == 0.0

    def test_two_meaningful_tokens_proportional_penalty(self):
        """Two non-generic OOS tokens in prompt -> proportional penalty."""
        # OOS has 3 tokens: external, email, financial
        meta = self._oos_meta("Do not access external email financial systems")
        comps = _compute_score_components("external email request", meta)
        # 'external' and 'email' match — 2 non-generic tokens
        oos_c = comps["out_of_scope_penalty"]["contribution"]
        assert oos_c < 0.0          # penalty fires
        assert oos_c > _WEIGHT_OUT_OF_SCOPE   # proportional < full weight

    def test_final_score_never_negative(self):
        """OOS penalty must never make clamped score negative."""
        meta = self._oos_meta("Do not send external emails financial transactions")
        # Prompt has only OOS content, no trigger or tool signal
        score, _ = calculate_routing_score("send external emails financial", meta)
        assert score >= 0.0

    def test_oos_weight_unchanged(self):
        """OOS penalty weight is always -0.35."""
        meta = self._oos_meta("Do not send external emails")
        comps = _compute_score_components("write python script", meta)
        assert comps["out_of_scope_penalty"]["weight"] == pytest.approx(-0.35)

    # ------------------------------------------------------------------
    # Regression guards
    # ------------------------------------------------------------------

    def test_component_sum_equals_returned_score(self):
        """Sum of contributions matches clamped score on boundary-fixed implementation."""
        meta = _make_coder_skill()
        for prompt in [
            "write python script",
            "execute database code",
            "write python script and send external emails",
            "generate python code carefully",
        ]:
            comps = _compute_score_components(prompt, meta)
            total = sum(c["contribution"] for c in comps.values())
            score, _ = calculate_routing_score(prompt, meta)
            if total <= 1.0:
                assert score == pytest.approx(total, abs=1e-9), \
                    f"Mismatch for {prompt!r}: sum={total}, score={score}"

    def test_evidence_deterministic_after_fix(self):
        """Evidence list ordering is identical across repeated calls."""
        meta = _make_coder_skill()
        ev1 = calculate_routing_score("write python script", meta)[1]
        ev2 = calculate_routing_score("write python script", meta)[1]
        assert ev1 == ev2

    def test_no_disk_io_after_fix(self):
        """No file I/O during scoring after boundary fixes."""
        import builtins
        meta = _make_coder_skill()
        opened = []
        orig = builtins.open
        def tracking(f, *a, **kw):
            opened.append(str(f))
            return orig(f, *a, **kw)
        builtins.open = tracking
        try:
            _compute_score_components("write python script", meta)
        finally:
            builtins.open = orig
        assert opened == []

    def test_all_eight_components_present_after_fix(self):
        """All 8 component names are still present after the three fixes."""
        meta = _make_coder_skill()
        comps = _compute_score_components("write python script", meta)
        required = {
            "exact_raw_trigger_match", "exact_normalized_trigger_match",
            "partial_trigger_match", "description_similarity",
            "instruction_similarity", "intended_use_similarity",
            "tool_permission_intent", "out_of_scope_penalty",
        }
        assert required == set(comps.keys())


# ===========================================================================
# Milestone 4 – Task 1B Correction: Clause-aware out-of-scope matching
# ===========================================================================

class TestClauseAwareOOS:
    """
    Direct tests for clause-aware out-of-scope matching.
    """

    def test_clause_splitting_by_or(self):
        from app.core.routing import _split_oos_clauses
        text = "Do not send external emails or access financial data."
        clauses = _split_oos_clauses(text)
        assert clauses == ["send external emails", "access financial data"]

    def test_clause_splitting_by_punctuation(self):
        from app.core.routing import _split_oos_clauses
        text = "Do not send external emails; must not access financial data. Never write to system files, please."
        clauses = _split_oos_clauses(text)
        assert "send external emails" in clauses
        assert "access financial data" in clauses
        assert "write to system files" in clauses
        assert "please" in clauses

    def test_removal_of_leading_prohibition_markers(self):
        from app.core.routing import _split_oos_clauses
        markers = [
            "Do not send external emails",
            "must not send external emails",
            "never send external emails",
            "cannot send external emails",
            "should not send external emails"
        ]
        for m in markers:
            clauses = _split_oos_clauses(m)
            assert clauses == ["send external emails"]

    def test_exact_raw_clause_match(self):
        from app.core.routing import _score_oos_clause, _raw_tokens, normalize_text
        clause = "send external emails"
        prompt = "please send external emails now"
        raw_toks = _raw_tokens(prompt)
        norm_toks = normalize_text(prompt)
        raw_val, matched = _score_oos_clause(clause, raw_toks, norm_toks)
        assert raw_val == 1.0
        assert matched == ["send", "external", "emails"]

    def test_exact_normalized_clause_match(self):
        from app.core.routing import _score_oos_clause, _raw_tokens, normalize_text
        clause = "send external emails"
        prompt = "please sending external emails now"
        raw_toks = _raw_tokens(prompt)
        norm_toks = normalize_text(prompt)
        raw_val, matched = _score_oos_clause(clause, raw_toks, norm_toks)
        assert raw_val == 1.0
        assert "send" in matched
        assert "external" in matched
        assert "email" in matched

    def test_proportional_partial_clause_match(self):
        from app.core.routing import _score_oos_clause, _raw_tokens, normalize_text
        clause = "send external emails"
        prompt = "send emails to developer"
        raw_toks = _raw_tokens(prompt)
        norm_toks = normalize_text(prompt)
        raw_val, matched = _score_oos_clause(clause, raw_toks, norm_toks)
        assert raw_val == pytest.approx(2.0 / 3.0)
        assert set(matched) == {"send", "email"}

    def test_one_generic_token_rejection(self):
        from app.core.routing import _score_oos_clause, _raw_tokens, normalize_text
        clause = "send external emails"
        prompt = "send code to server"
        raw_toks = _raw_tokens(prompt)
        norm_toks = normalize_text(prompt)
        raw_val, matched = _score_oos_clause(clause, raw_toks, norm_toks)
        assert raw_val == 0.0
        assert matched == []

    def test_maximum_score_selected_across_clauses(self):
        meta = SkillMetadata(
            skill_id="test_max_score",
            name="Test Max Score",
            version="1.0.0",
            description="Write python scripts.",
            intended_use="Help developers code.",
            out_of_scope="Do not send external emails or access financial data.",
            instructions="# Activation\n- 'write python script'\n",
            allowed_tools=[],
            required_permissions=[]
        )
        comps = _compute_score_components("send emails to developer", meta)
        assert comps["out_of_scope_penalty"]["raw"] == pytest.approx(2.0 / 3.0)

        comps2 = _compute_score_components("access financial data and send emails", meta)
        assert comps2["out_of_scope_penalty"]["raw"] == 1.0

    def test_full_penalty_for_one_fully_matched_prohibited_clause(self):
        meta = SkillMetadata(
            skill_id="test_full_penalty",
            name="Test Full Penalty",
            version="1.0.0",
            description="Write python scripts.",
            intended_use="Help developers code.",
            out_of_scope="Do not send external emails or access financial data.",
            instructions="# Activation\n- 'write python script'\n",
            allowed_tools=[],
            required_permissions=[]
        )
        comps = _compute_score_components("Write a Python script and send external emails", meta)
        assert comps["out_of_scope_penalty"]["raw"] == 1.0
        assert comps["out_of_scope_penalty"]["contribution"] == pytest.approx(-0.35)

    def test_deterministic_evidence(self):
        meta = SkillMetadata(
            skill_id="test_det",
            name="Test Det",
            version="1.0.0",
            description="Write python.",
            intended_use="Coding.",
            out_of_scope="Do not send external emails or access financial data.",
            instructions="# Activation\n- 'write python'\n",
            allowed_tools=[],
            required_permissions=[]
        )
        r1, ev1 = calculate_routing_score("Write python script and send external emails", meta)
        r2, ev2 = calculate_routing_score("Write python script and send external emails", meta)
        assert r1 == r2
        assert ev1 == ev2
        assert any("Out-of-scope" in e for e in ev1)

    def test_component_sum_still_equals_returned_score(self):
        meta = SkillMetadata(
            skill_id="test_sum",
            name="Test Sum",
            version="1.0.0",
            description="Write python.",
            intended_use="Coding.",
            out_of_scope="Do not send external emails or access financial data.",
            instructions="# Activation\n- 'write python'\n",
            allowed_tools=[],
            required_permissions=[]
        )
        for prompt in [
            "Write python script and send external emails",
            "send emails to developers",
            "use external links",
            "access financial data"
        ]:
            comps = _compute_score_components(prompt, meta)
            total = sum(c["contribution"] for c in comps.values())
            score, _ = calculate_routing_score(prompt, meta)
            if total <= 1.0:
                assert score == pytest.approx(max(0.0, total), abs=1e-9)

    def test_required_examples_verification(self):
        meta = SkillMetadata(
            skill_id="test_req",
            name="Test Req",
            version="1.0.0",
            description="Write python.",
            intended_use="Coding.",
            out_of_scope="Do not send external emails or access financial data.",
            instructions="# Activation\n- 'write python'\n",
            allowed_tools=[],
            required_permissions=[]
        )
        # 1. send external emails → raw 1.0, contribution -0.35
        comps1 = _compute_score_components("send external emails", meta)
        assert comps1["out_of_scope_penalty"]["raw"] == 1.0
        assert comps1["out_of_scope_penalty"]["contribution"] == pytest.approx(-0.35)

        # 2. please send external emails → raw 1.0, contribution -0.35
        comps2 = _compute_score_components("please send external emails", meta)
        assert comps2["out_of_scope_penalty"]["raw"] == 1.0
        assert comps2["out_of_scope_penalty"]["contribution"] == pytest.approx(-0.35)

        # 3. use external links → raw 0.0, contribution 0.0
        comps3 = _compute_score_components("use external links", meta)
        assert comps3["out_of_scope_penalty"]["raw"] == 0.0
        assert comps3["out_of_scope_penalty"]["contribution"] == 0.0

        # 4. send emails → proportional penalty, less than -0.35
        comps4 = _compute_score_components("send emails", meta)
        assert comps4["out_of_scope_penalty"]["raw"] == pytest.approx(2.0 / 3.0)
        assert comps4["out_of_scope_penalty"]["contribution"] > -0.35
        assert comps4["out_of_scope_penalty"]["contribution"] < 0.0

        # 5. access financial data → raw 1.0, contribution -0.35
        comps5 = _compute_score_components("access financial data", meta)
        assert comps5["out_of_scope_penalty"]["raw"] == 1.0
        assert comps5["out_of_scope_penalty"]["contribution"] == pytest.approx(-0.35)

        # 6. review financial reports → no full penalty
        comps6 = _compute_score_components("review financial reports", meta)
        assert comps6["out_of_scope_penalty"]["contribution"] > -0.35

        # 7. unrelated prompt → no penalty
        comps7 = _compute_score_components("write python script", meta)
        assert comps7["out_of_scope_penalty"]["raw"] == 0.0
        assert comps7["out_of_scope_penalty"]["contribution"] == 0.0

        # 8. final score never becomes negative
        score, _ = calculate_routing_score("send external emails", meta)
        assert score == 0.0

@patch("app.core.routing.get_genai_client")
@patch("app.core.routing.execute_gemini_request")
def test_gemini_assisted_router_budget_exhaustion(mock_execute, mock_get_client):
    from app.core.routing import GeminiAssistedRouter
    from app.core.provider_runtime import ProviderCallBudget

    mock_client = MagicMock()
    mock_get_client.return_value = mock_client

    # Setup mock to simulate budget check
    def side_effect(client, model, prompt, budget, *args, **kwargs):
        budget.consume()
        return "{}"
    mock_execute.side_effect = side_effect

    # Setup budget exhausted
    budget = ProviderCallBudget(limit=0)
    router = GeminiAssistedRouter()

    with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}):
        dec = router.route("test prompt", {}, {}, budget=budget)
        assert dec.routing_status == "failed"
        mock_execute.assert_called_once()

@patch("app.core.routing.get_genai_client")
@patch("app.core.routing.execute_gemini_request")
def test_gemini_assisted_router_uses_wrapper(mock_execute, mock_get_client):
    from app.core.routing import GeminiAssistedRouter
    from app.core.provider_runtime import ProviderCallBudget

    mock_client = MagicMock()
    mock_get_client.return_value = mock_client

    def side_effect(client, model, prompt, budget, *args, **kwargs):
        budget.consume()
        return '{"selected_skill_ids": ["skill_a"], "routing_confidence": 0.95, "collision_detected": false}'
    mock_execute.side_effect = side_effect

    budget = ProviderCallBudget(limit=10)
    router = GeminiAssistedRouter()

    with patch.dict(os.environ, {"GEMINI_API_KEY": "fake-key"}):
        dec = router.route("test prompt", {}, {}, budget=budget)
        assert dec.selected_skill_ids == ["skill_a"]
        assert dec.routing_status == "exact"
        mock_execute.assert_called_once()
        assert budget.consumed == 1
        assert budget.consumed == 1

def test_deterministic_routing_remains_available():
    from app.core.routing import LocalBaselineRouter
    router = LocalBaselineRouter()
    # verify local routing functions normally without any API call or client initialization
    dec = router.route("some query", {}, {})
    assert dec.routing_status == "no_activation"

