#!/usr/bin/env python3
"""Tests for per-user model profile system."""
import json
import os
import sys
import unittest

_project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_vendor_dir = os.path.join(_project_root, 'vendor')
if os.path.isdir(_vendor_dir) and _vendor_dir not in sys.path:
    sys.path.insert(0, _vendor_dir)
if _project_root not in sys.path:
    sys.path.insert(0, _project_root)

import app as app_module

flask_app = app_module.app
flask_app.config['TESTING'] = True
flask_app.config['SECRET_KEY'] = 'test-secret-profiles'


# ---------------------------------------------------------------------------
# Snapshot/restore helpers (same pattern as test_routes.py)
# ---------------------------------------------------------------------------

def _snapshot():
    config_snap = dict(app_module.CONFIG)
    auth_snap = {'users': [dict(u) for u in app_module.AUTH.get('users', [])],
                 'auth': dict(app_module.AUTH.get('auth', {}))}
    return config_snap, auth_snap


def _restore(snap):
    config_snap, auth_snap = snap
    app_module.CONFIG.clear()
    app_module.CONFIG.update(config_snap)
    app_module.AUTH.clear()
    app_module.AUTH.update(auth_snap)
    app_module.AUTH['users'] = [dict(u) for u in auth_snap['users']]
    app_module.AUTH['auth'] = auth_snap['auth']


# ---------------------------------------------------------------------------
# Task 1 tests: crypto helpers
# ---------------------------------------------------------------------------

class TestProfileCrypto(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip(self):
        """encrypt_profile_token / decrypt_profile_token roundtrip."""
        token = 'sk-test-1234567890'
        blob = app_module.encrypt_profile_token(token, 'alice', 'prof_aabb')
        self.assertIsInstance(blob, str)
        self.assertNotEqual(blob, token)
        result = app_module.decrypt_profile_token(blob, 'alice', 'prof_aabb')
        self.assertEqual(result, token)

    def test_wrong_username_cannot_decrypt(self):
        """A blob encrypted for alice cannot be decrypted as bob."""
        from itsdangerous import BadData, BadSignature
        blob = app_module.encrypt_profile_token('sk-secret', 'alice', 'prof_aabb')
        with self.assertRaises((BadData, BadSignature, Exception)):
            app_module.decrypt_profile_token(blob, 'bob', 'prof_aabb')

    def test_wrong_profile_id_cannot_decrypt(self):
        """A blob for prof_aabb cannot be decrypted under prof_ccdd."""
        from itsdangerous import BadData, BadSignature
        blob = app_module.encrypt_profile_token('sk-secret', 'alice', 'prof_aabb')
        with self.assertRaises((BadData, BadSignature, Exception)):
            app_module.decrypt_profile_token(blob, 'alice', 'prof_ccdd')

    def test_get_user_profiles_returns_empty_list_when_none(self):
        """get_user_profiles returns [] for user with no model_profiles key."""
        snap = _snapshot()
        try:
            app_module.AUTH['users'] = [{'username': 'alice', 'password_hash': 'x'}]
            profiles = app_module.get_user_profiles('alice')
            self.assertEqual(profiles, [])
        finally:
            _restore(snap)

    def test_load_profile_returns_none_for_missing_id(self):
        """load_profile returns None for an unknown profile_id."""
        snap = _snapshot()
        try:
            app_module.AUTH['users'] = [{'username': 'alice', 'password_hash': 'x',
                                          'model_profiles': []}]
            result = app_module.load_profile('alice', 'prof_xxxx')
            self.assertIsNone(result)
        finally:
            _restore(snap)

    def test_load_profile_returns_profile_for_known_id(self):
        """load_profile returns the matching profile dict."""
        snap = _snapshot()
        try:
            profile = {'id': 'prof_1234', 'name': 'Test', 'base_url': '',
                       'encrypted_auth_token': '', 'model': 'claude-opus-4-7',
                       'small_fast_model': '', 'is_default': True,
                       'created_at': '2026-01-01T00:00:00Z'}
            app_module.AUTH['users'] = [{'username': 'alice', 'password_hash': 'x',
                                          'model_profiles': [profile]}]
            result = app_module.load_profile('alice', 'prof_1234')
            self.assertEqual(result['name'], 'Test')
        finally:
            _restore(snap)


# ---------------------------------------------------------------------------
# Task 2 tests: validate_model_profile_input
# ---------------------------------------------------------------------------

class TestValidateModelProfileInput(unittest.TestCase):
    def _call(self, data):
        return app_module.validate_model_profile_input(data)

    def test_valid_minimal(self):
        """name + model is sufficient when base_url is empty."""
        cleaned, err = self._call({'name': 'MyProfile', 'model': 'claude-opus-4-7'})
        self.assertIsNone(err)
        self.assertEqual(cleaned['name'], 'MyProfile')

    def test_valid_with_proxy(self):
        """base_url https + auth_token accepted."""
        cleaned, err = self._call({
            'name': 'DeepSeek', 'model': 'deepseek-chat',
            'base_url': 'https://api.deepseek.com/anthropic',
            'auth_token': 'sk-testtoken123',
        })
        self.assertIsNone(err)
        self.assertEqual(cleaned['base_url'], 'https://api.deepseek.com/anthropic')

    def test_name_too_short(self):
        """Empty name is rejected."""
        _, err = self._call({'name': '', 'model': 'claude-opus-4-7'})
        self.assertIsNotNone(err)

    def test_name_too_long(self):
        """Name > 60 chars is rejected."""
        _, err = self._call({'name': 'x' * 61, 'model': 'claude-opus-4-7'})
        self.assertIsNotNone(err)

    def test_base_url_http_rejected(self):
        """http:// base_url is rejected (must be https)."""
        _, err = self._call({'name': 'Bad', 'model': 'x',
                              'base_url': 'http://api.example.com'})
        self.assertIsNotNone(err)

    def test_base_url_private_ip_rejected(self):
        """192.168.x.x base_url is rejected (SSRF)."""
        _, err = self._call({'name': 'Bad', 'model': 'x',
                              'base_url': 'https://192.168.1.1/anthropic'})
        self.assertIsNotNone(err)
        self.assertIn('ssrf', err.lower())

    def test_base_url_loopback_rejected(self):
        """127.0.0.1 base_url is rejected."""
        _, err = self._call({'name': 'Bad', 'model': 'x',
                              'base_url': 'https://127.0.0.1/anthropic'})
        self.assertIsNotNone(err)

    def test_base_url_10_network_rejected(self):
        """10.0.0.x base_url is rejected."""
        _, err = self._call({'name': 'Bad', 'model': 'x',
                              'base_url': 'https://10.0.0.1/api'})
        self.assertIsNotNone(err)

    def test_base_url_169_254_rejected(self):
        """169.254.x.x (link-local) is rejected."""
        _, err = self._call({'name': 'Bad', 'model': 'x',
                              'base_url': 'https://169.254.169.254/latest'})
        self.assertIsNotNone(err)

    def test_base_url_172_16_rejected(self):
        """172.16.x.x is rejected."""
        _, err = self._call({'name': 'Bad', 'model': 'x',
                              'base_url': 'https://172.16.0.1/api'})
        self.assertIsNotNone(err)

    def test_base_url_fc00_ipv6_rejected(self):
        """IPv6 ULA fc00::/7 is rejected."""
        _, err = self._call({'name': 'Bad', 'model': 'x',
                              'base_url': 'https://[fc00::1]/api'})
        self.assertIsNotNone(err)

    def test_auth_token_too_short(self):
        """auth_token < 8 chars is rejected."""
        _, err = self._call({'name': 'P', 'model': 'x', 'auth_token': 'short'})
        self.assertIsNotNone(err)

    def test_invalid_model_name(self):
        """model name with shell metacharacters is rejected."""
        _, err = self._call({'name': 'P', 'model': 'claude;rm -rf /'})
        self.assertIsNotNone(err)

    def test_missing_model(self):
        """model is required."""
        _, err = self._call({'name': 'P'})
        self.assertIsNotNone(err)


# ---------------------------------------------------------------------------
# Task 3 tests: startup migration
# ---------------------------------------------------------------------------

class TestStartupMigration(unittest.TestCase):
    def test_migrates_existing_api_key_to_profile(self):
        """User with encrypted_api_key but no model_profiles gets a profile seeded."""
        snap = _snapshot()
        try:
            from werkzeug.security import generate_password_hash
            # Inject a user with encrypted_api_key but no profiles
            encrypted = app_module.encrypt_api_key('sk-mykey', 'migrationuser')
            app_module.AUTH['users'] = [{
                'username': 'migrationuser',
                'password_hash': generate_password_hash('pass'),
                'role': 'user',
                'encrypted_api_key': encrypted,
                'model_profiles': [],
            }]
            app_module.migrate_api_keys_to_profiles()
            profiles = app_module.get_user_profiles('migrationuser')
            self.assertEqual(len(profiles), 1)
            self.assertEqual(profiles[0]['name'], 'Anthropic 官方')
            self.assertTrue(profiles[0]['is_default'])
            self.assertEqual(profiles[0]['base_url'], '')
        finally:
            _restore(snap)

    def test_skips_user_already_having_profiles(self):
        """User who already has profiles is untouched by migration."""
        snap = _snapshot()
        try:
            existing_profile = {'id': 'prof_kept', 'name': 'Existing',
                                 'base_url': '', 'encrypted_auth_token': '',
                                 'model': 'claude-opus-4-7', 'small_fast_model': '',
                                 'is_default': True, 'created_at': '2026-01-01T00:00:00Z'}
            app_module.AUTH['users'] = [{
                'username': 'alice', 'password_hash': 'x',
                'model_profiles': [existing_profile],
            }]
            app_module.migrate_api_keys_to_profiles()
            profiles = app_module.get_user_profiles('alice')
            self.assertEqual(len(profiles), 1)
            self.assertEqual(profiles[0]['id'], 'prof_kept')
        finally:
            _restore(snap)


if __name__ == '__main__':
    unittest.main()
