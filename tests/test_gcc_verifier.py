import sys
from pathlib import Path
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(PROJECT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

from src.verification.gcc_verifier import (
    GCC_AVAILABLE,
    VERIFIER_MODE,
    compile_and_verify_c_code,
    verify_file,
    VerificationResult,
)


@pytest.mark.skipif(not GCC_AVAILABLE, reason="GCC is not available on this system")
class TestGccVerifier:
    def test_gcc_available_flag(self):
        assert GCC_AVAILABLE is True
        assert VERIFIER_MODE in ("asan_ubsan", "asan", "fortify_stack_protect")

    def test_clean_function_harness(self):
        """A bare function snippet without main() should be wrapped and verified clean."""
        code = """
        int safe_add(int a, int b) {
            return a + b;
        }
        """
        res = compile_and_verify_c_code(code)
        assert res.compile_success is True
        assert res.verified is True
        assert res.exit_code == 0
        assert res.patch_confidence >= 0.70

    def test_full_program_clean_exit(self):
        """A complete program with main() returning 0 should pass verification."""
        code = """
        #include <stdio.h>
        int main(void) {
            printf("Test clean\\n");
            return 0;
        }
        """
        res = compile_and_verify_c_code(code)
        assert res.compile_success is True
        assert res.verified is True
        assert res.exit_code == 0

    def test_compile_error_reporting(self):
        """Code with invalid syntax should fail compilation and list errors."""
        code = """
        int bad_function(void) {
            undeclared_variable = 42;
            return undeclared_variable;
        }
        """
        res = compile_and_verify_c_code(code)
        assert res.compile_success is False
        assert res.verified is False
        assert len(res.compiler_errors) > 0
        assert res.patch_confidence == 0.0

    def test_nonzero_exit_fails_verification(self):
        """A binary that returns non-zero should not be verified."""
        code = """
        int main(void) {
            return 42;
        }
        """
        res = compile_and_verify_c_code(code)
        assert res.compile_success is True
        assert res.verified is False
        assert res.exit_code == 42

    def test_execution_timeout(self):
        """An infinite loop should trigger execution_timeout."""
        code = """
        int main(void) {
            while (1) { }
            return 0;
        }
        """
        res = compile_and_verify_c_code(code, timeout_sec=1)
        assert res.compile_success is True
        assert res.verified is False
        assert res.execution_timeout is True

    def test_verify_file_missing(self, tmp_path):
        """Non-existent file should report failure cleanly."""
        missing = tmp_path / "does_not_exist.c"
        res = verify_file(missing)
        assert res.verified is False
        assert res.compile_success is False
        assert "File not found" in res.compiler_errors[0]

    def test_post_patch_mitigation_verification_packet_parser(self):
        """Verify that patched fresh_packet_parser.c passes AST post-patch check."""
        from src.reasoning.knowledge_reasoning import get_deterministic_fallback_patch
        from src.analysis.predict_cwe import analyze_mitigations

        sample_path = Path("demo_samples/fresh_packet_parser.c")
        orig_code = sample_path.read_text(encoding="utf-8")
        patched_code = get_deterministic_fallback_patch(orig_code, "CWE-119")

        # Static post-patch check
        mit = analyze_mitigations(patched_code, ".c", [{"cwe_id": "CWE-119"}])
        assert mit.get("is_likely_patched") is True
        assert len(mit.get("unmitigated_sinks", [])) == 0

    def test_post_patch_mitigation_verification_ping_utility(self):
        """Verify that patched fresh_ping_utility.c passes AST post-patch check."""
        from src.reasoning.knowledge_reasoning import get_deterministic_fallback_patch
        from src.analysis.predict_cwe import analyze_mitigations

        sample_path = Path("demo_samples/fresh_ping_utility.c")
        orig_code = sample_path.read_text(encoding="utf-8")
        patched_code = get_deterministic_fallback_patch(orig_code, "CWE-78")

        # Static post-patch check
        mit = analyze_mitigations(patched_code, ".c", [{"cwe_id": "CWE-78"}])
        assert mit.get("is_likely_patched") is True
        assert "system" in mit.get("neutralized_sinks", [])

    def test_dynamic_buffer_overflow_crash_and_patch_clean(self):
        """Verify dynamic 100-byte exploit payload crashes unpatched code and passes patched code."""
        from src.reasoning.knowledge_reasoning import get_deterministic_fallback_patch
        from src.verification.gcc_verifier import run_dynamic_exploit_test

        sample_path = Path("demo_samples/fresh_packet_parser.c")
        orig_code = sample_path.read_text(encoding="utf-8")
        patched_code = get_deterministic_fallback_patch(orig_code, "CWE-119")

        dyn = run_dynamic_exploit_test(orig_code, patched_code, "CWE-119", timeout_sec=3)
        assert dyn["tested"] is True
        assert dyn["vulnerable_crashed"] is True
        assert dyn["patched_crashed"] is False
        assert dyn["payload_neutralized"] is True

    def test_dynamic_command_injection_neutralization(self):
        """Verify dynamic shell injection is executed by vulnerable ping and blocked by patched ping."""
        from src.reasoning.knowledge_reasoning import get_deterministic_fallback_patch
        from src.verification.gcc_verifier import run_dynamic_exploit_test

        sample_path = Path("demo_samples/fresh_ping_utility.c")
        orig_code = sample_path.read_text(encoding="utf-8")
        patched_code = get_deterministic_fallback_patch(orig_code, "CWE-78")

        dyn = run_dynamic_exploit_test(orig_code, patched_code, "CWE-78", timeout_sec=3)
        assert dyn["tested"] is True
        assert dyn["vulnerable_injected"] is True
        assert dyn["patched_injected"] is False
        assert dyn["payload_neutralized"] is True

    def test_verify_and_heal_patch_end_to_end(self, tmp_path):
        """Verify full verify_and_heal_patch lifecycle on packet parser sample."""
        from src.verification.gcc_verifier import verify_and_heal_patch

        sample_path = Path("demo_samples/fresh_packet_parser.c")
        orig_code = sample_path.read_text(encoding="utf-8")

        res = verify_and_heal_patch(
            original_code=orig_code,
            patched_code=None,
            primary_cwe="CWE-119",
            sample_name="test_packet_parser",
            save_dir=tmp_path,
            run_dynamic_exploit=True
        )

        assert res["verified"] is True
        assert res["compile_success"] is True
        assert res["static_check_passed"] is True
        assert res["dynamic_test"]["payload_neutralized"] is True
        assert res["patch_confidence"] >= 0.90
        assert (tmp_path / "test_packet_parser_patched.c").exists()

    def test_self_healing_retry_loop_on_syntax_error(self, tmp_path):
        """Verify self-healing retry loop recovers from an initial broken syntax patch."""
        from src.verification.gcc_verifier import verify_and_heal_patch

        orig_code = Path("demo_samples/fresh_packet_parser.c").read_text(encoding="utf-8")
        broken_patch = "int process_session_packet() { this is total syntax error ???;;; }"

        res = verify_and_heal_patch(
            original_code=orig_code,
            patched_code=broken_patch,
            primary_cwe="CWE-119",
            sample_name="test_healed_parser",
            max_retries=1,
            save_dir=tmp_path,
            run_dynamic_exploit=True
        )

        assert res["verified"] is True
        assert res["compile_success"] is True
        assert res["retries_used"] >= 1
        assert len(res["heal_history"]) >= 1
        assert res["patch_source"] in ("self_healed", "deterministic_fallback")

