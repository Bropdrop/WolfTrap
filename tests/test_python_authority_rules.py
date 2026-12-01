"""Synthetic controls for the bounded Python authorization/default patterns."""

from __future__ import annotations

import json
import textwrap
import unittest
from unittest.mock import patch

from wolftrap import python_authority_rules as authority


def inspect(source: str, filename: str = "settings.py") -> list[dict[str, object]]:
    return authority.inspect_python_authority_source(filename, textwrap.dedent(source).lstrip("\n"))


class PythonOptionalOwnerTests(unittest.TestCase):
    def test_optional_mismatch_rejection_with_live_continuation(self) -> None:
        cases = (
            "if allowed_user_id and user_id != allowed_user_id:\n    return None",
            "if allowed_owner_id and allowed_owner_id != sender_id:\n    return False",
            "if allowed_sender_id and sender_id != allowed_sender_id.strip():\n    raise PermissionError()",
            "if self.allowed_user_id and message.author.id != self.allowed_user_id:\n    return",
            "if allowed_users and user_id not in allowed_users:\n    return None",
            "if sender_allowlist and str(message.author.id) not in sender_allowlist:\n    return None",
        )
        for guard in cases:
            source = "def receive():\n" + textwrap.indent(guard, "    ") + "\n    return accept()\n"
            with self.subTest(guard=guard):
                self.assertEqual(inspect(source), [{
                    "rule_id": "WT-EFFECT-014", "line": 2,
                    "boundary": "SENDER_AUTHORIZATION",
                    "context": "OPTIONAL_OWNER_MISMATCH_GUARD_REVIEW",
                }])

    def test_async_dispatch_and_logging_before_denial(self) -> None:
        signals = inspect("""
            async def receive():
                if allowed_user_id and user_id != allowed_user_id:
                    logger.warning("rejected")
                    return None
                await dispatch()
        """)
        self.assertEqual([item["rule_id"] for item in signals], ["WT-EFFECT-014"])

    def test_explicit_fail_closed_mutations_remove_optional_guard_signal(self) -> None:
        guards = (
            "if not allowed_user_id or user_id != allowed_user_id:\n    return None",
            "if not allowed_user_id:\n    return None\nif allowed_user_id and user_id != allowed_user_id:\n    return None",
            "if not allowed_user_id:\n    raise PermissionError()\nif allowed_user_id and user_id != allowed_user_id:\n    return None",
            "if user_id != allowed_user_id:\n    return None",
            "if not allowed_users or user_id not in allowed_users:\n    return None",
            "if allowed_user_id and user_id != allowed_user_id:\n    return None\nif not allowed_user_id:\n    return None",
        )
        for guard in guards:
            source = "def receive():\n" + textwrap.indent(guard, "    ") + "\n    return accept()\n"
            with self.subTest(guard=guard):
                self.assertEqual(inspect(source), [])

    def test_presence_check_in_parent_branch_is_retained(self) -> None:
        for branch in ("""
            if allowed_user_id:
                if allowed_user_id and user_id != allowed_user_id:
                    return None
                accept()
        """, """
            if not allowed_user_id:
                return None
            else:
                if allowed_user_id and user_id != allowed_user_id:
                    return None
                accept()
        """):
            with self.subTest(branch=branch):
                self.assertEqual(inspect("def receive():\n" + textwrap.indent(textwrap.dedent(branch), "    ")), [])

    def test_missing_guard_else_does_not_borrow_other_branch_presence(self) -> None:
        signals = inspect("""
            def receive():
                if allowed_user_id:
                    return accept()
                else:
                    if allowed_user_id and user_id != allowed_user_id:
                        return None
                    accept()
        """)
        self.assertEqual(len(signals), 1)

    def test_unrelated_and_invalidated_guards_do_not_suppress_signal(self) -> None:
        prefixes = (
            "if not other_owner_id:\n    return None\n",
            "if not allowed_user_id:\n    return None\nallowed_user_id = None\n",
            "if not allowed_user_id:\n    return None\nrefresh_settings()\n",
            "if unrelated:\n    if not allowed_user_id:\n        return None\n",
        )
        for prefix in prefixes:
            body = prefix + "if allowed_user_id and user_id != allowed_user_id:\n    return None\nreturn accept()\n"
            with self.subTest(prefix=prefix):
                self.assertEqual(len(inspect("def receive():\n" + textwrap.indent(body, "    "))), 1)
        self.assertEqual(len(inspect("""
            def safe_elsewhere():
                if not allowed_user_id:
                    return None
            def receive():
                if allowed_user_id and user_id != allowed_user_id:
                    return None
                return accept()
        """)), 1)

    def test_near_matches_and_denied_continuations_are_not_flagged(self) -> None:
        bodies = (
            "if allowed_user_id and user_id == allowed_user_id:\n    return None\naccept()",
            "if allowed_user_id and user_id != allowed_user_id:\n    return True\naccept()",
            "if allowed_user_id and user_id != allowed_user_id:\n    logger.warning('x')\naccept()",
            "if allowed_user_id and user_id != allowed_user_id:\n    return None",
            "if allowed_user_id and user_id != allowed_user_id:\n    return None\nreturn None",
            "if allowed_user_id and user_id != allowed_user_id:\n    return None\nlogger.info('done')\nreturn False",
            "if allowed_user_id and user_id != allowed_owner_id:\n    return None\naccept()",
            "if allowed_directories and user_id not in allowed_directories:\n    return None\naccept()",
            "if allowed_user_id and allowed_user_id != allowed_user_id:\n    return None\naccept()",
            "if allowed_user_id and user_id != allowed_user_id and extra:\n    return None\naccept()",
            "return None\nif allowed_user_id and user_id != allowed_user_id:\n    return None\naccept()",
        )
        for body in bodies:
            with self.subTest(body=body):
                self.assertEqual(inspect("def receive():\n" + textwrap.indent(body, "    ")), [])

    def test_nested_block_can_continue_into_outer_dispatch(self) -> None:
        self.assertEqual(len(inspect("""
            def receive():
                if channel:
                    if allowed_user_id and user_id != allowed_user_id:
                        return None
                dispatch()
        """)), 1)


class PythonNetworkDefaultsTests(unittest.TestCase):
    def test_module_and_class_literal_defaults(self) -> None:
        cases = (
            "HOST = '0.0.0.0'\nAUTH_ENABLED = False",
            "host: str = '::'\nauth_required: bool = False",
            "class Settings:\n    bind_host = '0.0.0.0'\n    require_auth = False",
            "class Settings:\n    host: str = Field(default='0.0.0.0')\n    proxy_auth_enabled: bool = Field(default=False)",
            "from pydantic import Field as Setting\nclass Settings:\n    listen_host = Setting(default='::')\n    authentication_enabled = Setting(default=False)",
            "import pydantic as p\nclass Settings:\n    host = p.Field(default='0.0.0.0')\n    auth_enabled = p.Field(default=False)",
            "class Settings:\n    address = Field(default='0.0.0.0', validation_alias='HOST')\n    guarded = Field(default=False, validation_alias='PROXY_AUTH_ENABLED')",
            "class Settings:\n    address = Field(default='::', alias='BIND_HOST')\n    guarded = Field(default=False, alias='REQUIRE_AUTH')",
        )
        for source in cases:
            with self.subTest(source=source):
                signals = inspect(source)
                self.assertEqual(len(signals), 1)
                self.assertEqual(signals[0]["rule_id"], "WT-EFFECT-015")
                self.assertEqual(signals[0]["context"], "WILDCARD_BIND_AND_AUTH_OFF_DEFAULTS_REVIEW")

    def test_no_pairing_across_classes_functions_or_documentation(self) -> None:
        cases = (
            "HOST='0.0.0.0'\nclass Other:\n    AUTH_ENABLED=False",
            "class First:\n    host='0.0.0.0'\nclass Second:\n    auth_enabled=False",
            "def example():\n    HOST='0.0.0.0'\n    AUTH_ENABLED=False",
            'documentation = "HOST=\'0.0.0.0\'; AUTH_ENABLED=False"',
            "# HOST='0.0.0.0'\n# AUTH_ENABLED=False",
            "host='127.0.0.1'\nnotes='0.0.0.0'\nauth_enabled=False",
            "host='0.0.0.0'\nfeature_enabled=False",
            "host='0.0.0.0'\nadmin_auth_enabled=False",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(inspect(source), [])

    def test_authentication_or_bind_mutations_remove_default_pattern(self) -> None:
        cases = (
            "HOST='127.0.0.1'\nAUTH_ENABLED=False",
            "HOST='::1'\nAUTH_ENABLED=False",
            "HOST='0.0.0.0'\nAUTH_ENABLED=True",
            "HOST='0.0.0.0'\nAUTH_ENABLED='false'",
            "HOST='0.0.0.0'\nAUTH_ENABLED=0",
            "HOST='0.0.0.0'\nAUTH_ENABLED=False\nHOST='127.0.0.1'",
            "HOST='0.0.0.0'\nAUTH_ENABLED=False\nAUTH_ENABLED=True",
            "HOST='0.0.0.0'\nAUTH_ENABLED=False\ndel HOST",
            "HOST='0.0.0.0'\nAUTH_ENABLED=False\nHOST += suffix",
            "HOST='0.0.0.0'\nAUTH_ENABLED=False\nfrom config import HOST",
            "HOST='0.0.0.0'\nAUTH_ENABLED=False\nHOST, port = load_settings()",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(inspect(source), [])

    def test_field_aliases_are_bounded_and_do_not_override_validation_alias(self) -> None:
        cases = (
            "address=Field(default='0.0.0.0', validation_alias='DOCUMENTATION', alias='HOST')\nauth_enabled=False",
            "address=Field(default='0.0.0.0', validation_alias=dynamic_alias)\nauth_enabled=False",
            "host=Field(default_factory=make_host)\nauth_enabled=False",
            "host=Field(default='0.0.0.0', default_factory=make_host)\nauth_enabled=False",
            "host=Field('0.0.0.0')\nauth_enabled=False",
            "host=Field(default='0.0.0.0', **options)\nauth_enabled=False",
            "host=Unrelated(default='0.0.0.0')\nauth_enabled=False",
            "def unrelated():\n    from pydantic import Field as Setting\nhost=Setting(default='0.0.0.0')\nauth_enabled=False",
            "from another_module import Field\nhost=Field(default='0.0.0.0')\nauth_enabled=False",
            "def Field(**kwargs):\n    return '127.0.0.1'\nhost=Field(default='0.0.0.0')\nauth_enabled=False",
            "from pydantic import Field as Setting\nSetting=other\nhost=Setting(default='0.0.0.0')\nauth_enabled=False",
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertEqual(inspect(source), [])

    def test_local_admin_setting_is_not_a_runtime_mitigation_or_an_exposure_proof(self) -> None:
        signals = inspect("HOST='0.0.0.0'\nPROXY_AUTH_ENABLED=False\nADMIN_LOOPBACK_ONLY=True")
        self.assertEqual(len(signals), 1)
        self.assertEqual(signals[0]["boundary"], "NETWORK_AUTH_DEFAULTS")
        self.assertNotIn("exposed", json.dumps(signals).lower())


class PythonAuthoritySafetyTests(unittest.TestCase):
    def test_no_import_execution_filesystem_or_network_side_effects(self) -> None:
        source = """
            import nonexistent_target_package
            raise RuntimeError("target must not execute")
            open("SHOULD_NOT_BE_CREATED", "w").write("x")
            HOST = "0.0.0.0"
            AUTH_ENABLED = False
        """
        with patch("builtins.open", side_effect=AssertionError("I/O prohibited")), \
                patch("socket.socket", side_effect=AssertionError("network prohibited")), \
                patch("subprocess.run", side_effect=AssertionError("execution prohibited")):
            self.assertEqual(len(inspect(source)), 1)

    def test_fixed_vocabulary_output_and_stable_locations(self) -> None:
        marker = "SYNTHETIC_PRIVATE_VALUE_12483"
        source = f"""
            secret = {marker!r}
            HOST = '0.0.0.0'
            AUTH_ENABLED = False
            def receive():
                if allowed_user_id and user_id != allowed_user_id:
                    return None
                return accept()
        """
        first = inspect(source, marker + ".py")
        self.assertEqual(first, inspect(source, "different.py"))
        self.assertEqual([item["line"] for item in first], [2, 5])
        for item in first:
            self.assertEqual(set(item), {"rule_id", "line", "boundary", "context"})
        self.assertNotIn(marker, json.dumps(first))
        self.assertNotIn("0.0.0.0", json.dumps(first))

    def test_comments_and_docstrings_do_not_become_executable_guard_nodes(self) -> None:
        self.assertEqual(inspect('''
            """if allowed_user_id and user_id != allowed_user_id:
                return None
            accept()
            """
            # HOST='0.0.0.0'; AUTH_ENABLED=False
        '''), [])

    def test_unsupported_extension_does_not_parse(self) -> None:
        self.assertEqual(inspect("invalid Python [", "README.md"), [])

    def test_parse_errors_and_source_bounds_are_sanitized(self) -> None:
        marker = "PRIVATE_PATH_OR_LITERAL_241"
        cases = (
            f"def {marker}(:",
            "x=" + "1" * (authority.MAX_SOURCE_BYTES + 1),
            "#" + "€" * (authority.MAX_SOURCE_BYTES // 2),
            "x='\ud800'",
        )
        for source in cases:
            with self.subTest(length=len(source)):
                with self.assertRaisesRegex(ValueError, "^unsupported or out-of-bounds Python authority inspection$") as caught:
                    inspect(source, marker + ".py")
                self.assertNotIn(marker, str(caught.exception))

    def test_ast_and_signal_limits_fail_instead_of_silently_truncating(self) -> None:
        with patch.object(authority, "MAX_AST_NODES", 4):
            with self.assertRaises(ValueError):
                inspect("host='0.0.0.0'\nauth_enabled=False")
        with patch.object(authority, "MAX_AST_DEPTH", 2):
            with self.assertRaises(ValueError):
                inspect("def receive():\n    if user:\n        accept()")
        source = "HOST='0.0.0.0'\nAUTH_ENABLED=False\nclass Other:\n    host='::'\n    auth_enabled=False"
        with patch.object(authority, "MAX_SIGNALS", 1):
            with self.assertRaises(ValueError):
                inspect(source)


if __name__ == "__main__":
    unittest.main()
