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


if __name__ == '__main__':
    unittest.main()
