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
# Auth / CSRF helpers (mirrored from test_routes.py)
# ---------------------------------------------------------------------------

def _get_csrf(client):
    """Fetch a CSRF token for the current session."""
    resp = client.get('/api/csrf-token')
    return json.loads(resp.data)['csrf_token']


def _csrf_headers(client):
    """Return headers dict with a valid CSRF token and JSON content type."""
    return {'X-CSRF-Token': _get_csrf(client),
            'Content-Type': 'application/json'}


def _login(client, username='alice', password='alicepass'):
    """POST /login with JSON credentials and return the response."""
    return client.post(
        '/login',
        data=json.dumps({'username': username, 'password': password}),
        content_type='application/json',
    )


def _make_auth_user(username='alice', password='alicepass', role='user',
                    profiles=None):
    """Build a user dict suitable for AUTH['users']."""
    from werkzeug.security import generate_password_hash
    pw_hash = generate_password_hash(password)
    user = {
        'username': username,
        'password_hash': pw_hash,
        'role': role,
    }
    if profiles is not None:
        user['model_profiles'] = profiles
    return user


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


# ---------------------------------------------------------------------------
# Task 4 tests: model profile CRUD REST routes
# ---------------------------------------------------------------------------

class TestModelProfileRoutes(unittest.TestCase):
    def setUp(self):
        from werkzeug.security import generate_password_hash
        self.snap = _snapshot()
        app_module.AUTH['auth'] = {'enabled': True, 'username': 'admin',
                                    'password_hash': generate_password_hash('adminpass')}
        app_module.AUTH['users'] = [_make_auth_user()]

    def tearDown(self):
        _restore(self.snap)

    def test_get_profiles_requires_login(self):
        with flask_app.test_client() as client:
            resp = client.get('/api/v1/model-profiles')
            self.assertEqual(resp.status_code, 401)

    def test_get_profiles_returns_empty_list(self):
        with flask_app.test_client() as client:
            with client.session_transaction() as sess:
                sess['username'] = 'alice'
                sess['authenticated'] = True
            resp = client.get('/api/v1/model-profiles')
            self.assertEqual(resp.status_code, 200)
            data = json.loads(resp.data)
            self.assertIn('profiles', data)
            self.assertEqual(data['profiles'], [])

    def test_get_profiles_does_not_expose_token(self):
        profile = {'id': 'prof_1111', 'name': 'Test', 'base_url': '',
                   'encrypted_auth_token': 'secret-blob',
                   'model': 'claude-opus-4-7', 'small_fast_model': '',
                   'is_default': True, 'created_at': '2026-01-01T00:00:00Z'}
        app_module.AUTH['users'] = [_make_auth_user(profiles=[profile])]
        with flask_app.test_client() as client:
            with client.session_transaction() as sess:
                sess['username'] = 'alice'
                sess['authenticated'] = True
            resp = client.get('/api/v1/model-profiles')
            raw = resp.data.decode()
            self.assertNotIn('secret-blob', raw)
            self.assertNotIn('encrypted_auth_token', raw)
            data = json.loads(resp.data)
            self.assertTrue(data['profiles'][0]['has_token'])

    def test_create_profile_minimal(self):
        with flask_app.test_client() as client:
            with client.session_transaction() as sess:
                sess['username'] = 'alice'
                sess['authenticated'] = True
            payload = {'name': 'New Profile', 'model': 'claude-opus-4-7'}
            resp = client.post('/api/v1/model-profiles',
                               data=json.dumps(payload),
                               headers=_csrf_headers(client))
            self.assertEqual(resp.status_code, 201)
            data = json.loads(resp.data)
            self.assertIn('id', data)
            self.assertTrue(data['id'].startswith('prof_'))

    def test_create_profile_ssrf_rejected(self):
        with flask_app.test_client() as client:
            with client.session_transaction() as sess:
                sess['username'] = 'alice'
                sess['authenticated'] = True
            payload = {'name': 'Bad', 'model': 'x',
                       'base_url': 'https://192.168.1.1/api'}
            resp = client.post('/api/v1/model-profiles',
                               data=json.dumps(payload),
                               headers=_csrf_headers(client))
            self.assertEqual(resp.status_code, 422)
            data = json.loads(resp.data)
            self.assertIn('ssrf', data.get('error', '').lower())

    def test_create_profile_quota_exceeded(self):
        profiles = [{'id': f'prof_{i:04x}', 'name': f'P{i}', 'base_url': '',
                     'encrypted_auth_token': '', 'model': 'x', 'small_fast_model': '',
                     'is_default': i == 0, 'created_at': '2026-01-01T00:00:00Z'}
                    for i in range(20)]
        app_module.AUTH['users'] = [_make_auth_user(profiles=profiles)]
        with flask_app.test_client() as client:
            with client.session_transaction() as sess:
                sess['username'] = 'alice'
                sess['authenticated'] = True
            payload = {'name': 'One Too Many', 'model': 'x'}
            resp = client.post('/api/v1/model-profiles',
                               data=json.dumps(payload),
                               headers=_csrf_headers(client))
            self.assertEqual(resp.status_code, 422)
            self.assertIn('quota', json.loads(resp.data).get('error', ''))

    def test_create_profile_requires_csrf(self):
        with flask_app.test_client() as client:
            with client.session_transaction() as sess:
                sess['username'] = 'alice'
                sess['authenticated'] = True
            resp = client.post('/api/v1/model-profiles',
                               data=json.dumps({'name': 'X', 'model': 'y'}),
                               content_type='application/json')
            self.assertEqual(resp.status_code, 403)

    def test_put_profile_owner_check(self):
        profile = {'id': 'prof_aaaa', 'name': 'Alice P', 'base_url': '',
                   'encrypted_auth_token': '', 'model': 'claude-opus-4-7',
                   'small_fast_model': '', 'is_default': True,
                   'created_at': '2026-01-01T00:00:00Z'}
        app_module.AUTH['users'] = [
            _make_auth_user('alice', profiles=[profile]),
            _make_auth_user('bob'),
        ]
        with flask_app.test_client() as client:
            with client.session_transaction() as sess:
                sess['username'] = 'bob'
                sess['authenticated'] = True
            resp = client.put('/api/v1/model-profiles/prof_aaaa',
                              data=json.dumps({'name': 'Hijack', 'model': 'x'}),
                              headers=_csrf_headers(client))
            self.assertEqual(resp.status_code, 403)

    def test_delete_profile_not_found(self):
        with flask_app.test_client() as client:
            with client.session_transaction() as sess:
                sess['username'] = 'alice'
                sess['authenticated'] = True
            resp = client.delete('/api/v1/model-profiles/prof_none',
                                 headers=_csrf_headers(client))
            self.assertEqual(resp.status_code, 404)

    def test_delete_active_profile_rejected(self):
        profile = {'id': 'prof_active', 'name': 'Active', 'base_url': '',
                   'encrypted_auth_token': '', 'model': 'x',
                   'small_fast_model': '', 'is_default': True,
                   'created_at': '2026-01-01T00:00:00Z'}
        app_module.AUTH['users'] = [_make_auth_user(profiles=[profile])]
        sid = 'test-session-del'
        with app_module.chat_sessions_lock:
            app_module.chat_sessions[sid] = {
                'username': 'alice', 'active_profile_id': 'prof_active'
            }
        try:
            with flask_app.test_client() as client:
                with client.session_transaction() as sess:
                    sess['username'] = 'alice'
                    sess['authenticated'] = True
                resp = client.delete('/api/v1/model-profiles/prof_active',
                                     headers=_csrf_headers(client))
                self.assertEqual(resp.status_code, 422)
                self.assertIn('active', json.loads(resp.data).get('error', '').lower())
        finally:
            with app_module.chat_sessions_lock:
                app_module.chat_sessions.pop(sid, None)

    def test_set_default_updates_is_default(self):
        p1 = {'id': 'prof_1111', 'name': 'P1', 'base_url': '',
              'encrypted_auth_token': '', 'model': 'x', 'small_fast_model': '',
              'is_default': True, 'created_at': '2026-01-01T00:00:00Z'}
        p2 = {'id': 'prof_2222', 'name': 'P2', 'base_url': '',
              'encrypted_auth_token': '', 'model': 'x', 'small_fast_model': '',
              'is_default': False, 'created_at': '2026-01-01T00:00:00Z'}
        app_module.AUTH['users'] = [_make_auth_user(profiles=[p1, p2])]
        with flask_app.test_client() as client:
            with client.session_transaction() as sess:
                sess['username'] = 'alice'
                sess['authenticated'] = True
            resp = client.post('/api/v1/model-profiles/prof_2222/default',
                               headers=_csrf_headers(client))
            self.assertEqual(resp.status_code, 200)
            profiles = app_module.get_user_profiles('alice')
            defaults = [p for p in profiles if p['is_default']]
            self.assertEqual(len(defaults), 1)
            self.assertEqual(defaults[0]['id'], 'prof_2222')


# ---------------------------------------------------------------------------
# Task 5 tests: build_claude_env with active_profile_id
# ---------------------------------------------------------------------------

class TestBuildClaudeEnvWithProfiles(unittest.TestCase):
    ANTHROPIC_ENV_VARS = ('ANTHROPIC_BASE_URL', 'ANTHROPIC_AUTH_TOKEN',
                          'ANTHROPIC_API_KEY', 'ANTHROPIC_SMALL_FAST_MODEL')

    def setUp(self):
        self.snap = _snapshot()
        self._saved_env = {}
        for var in self.ANTHROPIC_ENV_VARS:
            if var in os.environ:
                self._saved_env[var] = os.environ.pop(var)

    def tearDown(self):
        _restore(self.snap)
        for var, value in self._saved_env.items():
            os.environ[var] = value

    def _inject_user_with_profile(self, profile):
        from werkzeug.security import generate_password_hash
        app_module.AUTH['users'] = [{
            'username': 'alice',
            'password_hash': generate_password_hash('pass'),
            'role': 'user',
            'encrypted_api_key': '',
            'model_profiles': [profile],
        }]

    def test_official_profile_no_env_injection(self):
        """Official profile (empty base_url) does not inject ANTHROPIC_BASE_URL."""
        profile = {'id': 'prof_off', 'name': 'Official', 'base_url': '',
                   'encrypted_auth_token': '', 'model': 'claude-opus-4-7',
                   'small_fast_model': '', 'is_default': True,
                   'created_at': '2026-01-01T00:00:00Z'}
        self._inject_user_with_profile(profile)
        env = app_module.build_claude_env({'active_profile_id': 'prof_off'}, username='alice')
        self.assertNotIn('ANTHROPIC_BASE_URL', env)
        self.assertNotIn('ANTHROPIC_AUTH_TOKEN', env)

    def test_proxy_profile_injects_base_url_and_token(self):
        """Proxy profile injects BASE_URL and AUTH_TOKEN, removes API_KEY."""
        encrypted = app_module.encrypt_profile_token('sk-proxy-token', 'alice', 'prof_prx')
        profile = {'id': 'prof_prx', 'name': 'Proxy', 'base_url': 'https://api.example.com',
                   'encrypted_auth_token': encrypted, 'model': 'deepseek-chat',
                   'small_fast_model': '', 'is_default': True,
                   'created_at': '2026-01-01T00:00:00Z'}
        self._inject_user_with_profile(profile)
        env = app_module.build_claude_env({'active_profile_id': 'prof_prx'}, username='alice')
        self.assertEqual(env.get('ANTHROPIC_BASE_URL'), 'https://api.example.com')
        self.assertEqual(env.get('ANTHROPIC_AUTH_TOKEN'), 'sk-proxy-token')
        self.assertNotIn('ANTHROPIC_API_KEY', env)

    def test_proxy_profile_injects_small_fast_model(self):
        """small_fast_model field is injected as ANTHROPIC_SMALL_FAST_MODEL."""
        encrypted = app_module.encrypt_profile_token('sk-x', 'alice', 'prof_sfm')
        profile = {'id': 'prof_sfm', 'name': 'SFM', 'base_url': 'https://api.example.com',
                   'encrypted_auth_token': encrypted, 'model': 'deepseek-chat',
                   'small_fast_model': 'deepseek-chat', 'is_default': True,
                   'created_at': '2026-01-01T00:00:00Z'}
        self._inject_user_with_profile(profile)
        env = app_module.build_claude_env({'active_profile_id': 'prof_sfm'}, username='alice')
        self.assertEqual(env.get('ANTHROPIC_SMALL_FAST_MODEL'), 'deepseek-chat')

    def test_no_active_profile_id_unchanged(self):
        """flags without active_profile_id leaves env unchanged (old path)."""
        env = app_module.build_claude_env({}, username='alice')
        self.assertNotIn('ANTHROPIC_BASE_URL', env)


# ---------------------------------------------------------------------------
# Task 6 tests: chat session lifecycle with active_profile_id
# ---------------------------------------------------------------------------

class TestChatSessionProfile(unittest.TestCase):
    def setUp(self):
        self.snap = _snapshot()
        from werkzeug.security import generate_password_hash
        profile = {'id': 'prof_chat', 'name': 'Test', 'base_url': '',
                   'encrypted_auth_token': '', 'model': 'claude-opus-4-7',
                   'small_fast_model': '', 'is_default': True,
                   'created_at': '2026-01-01T00:00:00Z'}
        app_module.AUTH['users'] = [{
            'username': 'alice',
            'password_hash': generate_password_hash('pass'),
            'role': 'user',
            'model_profiles': [profile],
        }]
        app_module.AUTH['auth'] = {'enabled': True, 'username': 'admin',
                                    'password_hash': generate_password_hash('adminpass')}

    def tearDown(self):
        with app_module.chat_sessions_lock:
            app_module.chat_sessions.clear()
        _restore(self.snap)

    def test_get_session_returns_active_profile_id(self):
        """A session dict that has active_profile_id exposes it via GET."""
        sid = 'test-sid-profile'
        with app_module.chat_sessions_lock:
            app_module.chat_sessions[sid] = {
                'username': 'alice',
                'active_profile_id': 'prof_chat',
                'messages': [],
                'project': '/tmp',
                'flags': {},
            }
        with flask_app.test_client() as client:
            # Bypass login via session transaction to avoid rate limiter cross-test pollution
            with client.session_transaction() as sess:
                sess['username'] = 'alice'
                sess['authenticated'] = True
            resp = client.get(f'/api/v1/session/{sid}')
            self.assertEqual(resp.status_code, 200)
            data = json.loads(resp.data)
            self.assertEqual(data.get('active_profile_id'), 'prof_chat')


# ---------------------------------------------------------------------------
# Task 7 tests: hot-switch profile for running chat sessions
# ---------------------------------------------------------------------------

class TestSwitchProfile(unittest.TestCase):
    def setUp(self):
        self.snap = _snapshot()
        from werkzeug.security import generate_password_hash
        p1 = {'id': 'prof_A', 'name': 'ProfileA', 'base_url': '',
              'encrypted_auth_token': '', 'model': 'claude-opus-4-7',
              'small_fast_model': '', 'is_default': True,
              'created_at': '2026-01-01T00:00:00Z'}
        p2 = {'id': 'prof_B', 'name': 'ProfileB', 'base_url': '',
              'encrypted_auth_token': '', 'model': 'claude-sonnet-4-6',
              'small_fast_model': '', 'is_default': False,
              'created_at': '2026-01-01T00:00:00Z'}
        app_module.AUTH['users'] = [{
            'username': 'alice',
            'password_hash': generate_password_hash('testpass123'),
            'role': 'user',
            'model_profiles': [p1, p2],
        }]
        app_module.AUTH['auth'] = {'enabled': True, 'username': 'admin',
                                    'password_hash': generate_password_hash('adminpass')}
        self.sid = 'switch-test-sid'
        with app_module.chat_sessions_lock:
            app_module.chat_sessions[self.sid] = {
                'username': 'alice',
                'active_profile_id': 'prof_A',
                'claude_session_id': 'cs_test_123',
                'messages': [],
                'project': '/tmp',
                'flags': {},
            }

    def tearDown(self):
        with app_module.chat_sessions_lock:
            app_module.chat_sessions.pop(self.sid, None)
        _restore(self.snap)

    def test_switch_profile_wrong_user_rejected(self):
        """Bob cannot switch alice's session profile."""
        app_module.AUTH['users'].append(_make_auth_user('bob'))
        with flask_app.test_client() as client:
            with client.session_transaction() as sess:
                sess['username'] = 'bob'
                sess['authenticated'] = True
            resp = client.post(f'/api/v1/chat/{self.sid}/switch-profile',
                               data=json.dumps({'profile_id': 'prof_B'}),
                               headers=_csrf_headers(client))
            self.assertEqual(resp.status_code, 403)

    def test_switch_profile_unknown_profile_rejected(self):
        """Switching to a non-existent profile returns 404."""
        with flask_app.test_client() as client:
            with client.session_transaction() as sess:
                sess['username'] = 'alice'
                sess['authenticated'] = True
            resp = client.post(f'/api/v1/chat/{self.sid}/switch-profile',
                               data=json.dumps({'profile_id': 'prof_XXXX'}),
                               headers=_csrf_headers(client))
            self.assertEqual(resp.status_code, 404)

    def test_switch_profile_updates_active_profile_id(self):
        """Successful switch updates active_profile_id in chat_sessions."""
        import unittest.mock as mock
        with mock.patch.object(app_module, 'active_chat_processes', {}):
            with mock.patch.object(app_module.socketio, 'emit', return_value=None):
                with mock.patch.object(app_module, 'save_session', return_value=None):
                    with flask_app.test_client() as client:
                        with client.session_transaction() as sess:
                            sess['username'] = 'alice'
                            sess['authenticated'] = True
                        csrf = _get_csrf(client)
                        resp = client.post(f'/api/v1/chat/{self.sid}/switch-profile',
                                           data=json.dumps({'profile_id': 'prof_B'}),
                                           headers={'X-CSRF-Token': csrf, 'Content-Type': 'application/json'})
                        self.assertIn(resp.status_code, (200, 202))
                        with app_module.chat_sessions_lock:
                            sess_data = app_module.chat_sessions.get(self.sid, {})
                        self.assertEqual(sess_data.get('active_profile_id'), 'prof_B')


if __name__ == '__main__':
    unittest.main()
