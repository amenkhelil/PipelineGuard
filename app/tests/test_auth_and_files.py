"""
Automated unit & integration tests for authentication and file sharing workflows.
"""
import io
import re
from models.models import User, File


def test_health_check_endpoint(client):
    """Health check endpoint should return 200 OK with healthy status."""
    response = client.get('/health')
    assert response.status_code == 200
    json_data = response.get_json()
    assert json_data['status'] == 'healthy'
    assert json_data['service'] == 'secureshare'


def test_index_redirects_to_login_for_anonymous(client):
    """Anonymous visitors to / should be redirected to /login."""
    response = client.get('/', follow_redirects=False)
    assert response.status_code == 302
    assert '/login' in response.headers['Location']


def test_user_registration_success(client, app):
    """Registering with valid credentials creates a user in the database."""
    response = client.post('/register', data={
        'name': 'Alice Smith',
        'email': 'alice@example.com',
        'password': 'StrongPassword123!',
        'confirm_password': 'StrongPassword123!'
    }, follow_redirects=True)

    assert response.status_code == 200
    assert b'Account created successfully' in response.data

    with app.app_context():
        user = User.query.filter_by(email='alice@example.com').first()
        assert user is not None
        assert user.name == 'Alice Smith'
        assert user.check_password('StrongPassword123!') is True


def test_registration_validation_short_password(client):
    """Password with less than 8 characters should fail validation."""
    response = client.post('/register', data={
        'name': 'Bob',
        'email': 'bob@example.com',
        'password': 'short',
        'confirm_password': 'short'
    }, follow_redirects=True)

    assert response.status_code == 200
    assert b'Password must be at least 8 characters' in response.data


def test_login_invalid_credentials(client):
    """Login with invalid credentials should fail with error message."""
    response = client.post('/login', data={
        'email': 'nonexistent@example.com',
        'password': 'WrongPassword123'
    }, follow_redirects=True)

    assert response.status_code == 200
    assert b'Invalid email or password' in response.data


def test_dashboard_requires_authentication(client):
    """Accessing /dashboard without logging in redirects to /login."""
    response = client.get('/dashboard', follow_redirects=False)
    assert response.status_code == 302
    assert '/login' in response.headers['Location']


def test_file_upload_and_list(auth_client, app):
    """Authenticated user can upload a file and see it listed."""
    data = {
        'file': (io.BytesIO(b'PipelineGuard security test content'), 'test_report.txt')
    }
    response = auth_client.post('/upload', data=data, content_type='multipart/form-data', follow_redirects=True)
    assert response.status_code == 200
    assert b'uploaded successfully' in response.data

    with app.app_context():
        file_record = File.query.filter_by(original_filename='test_report.txt').first()
        assert file_record is not None
        assert file_record.file_size > 0


def test_file_sharing_token_generation_and_access(auth_client, client, app):
    """Generating a share token allows public access via /share/<token>."""
    # 1. Upload a file first
    upload_data = {
        'file': (io.BytesIO(b'Shared secret report'), 'confidential.txt')
    }
    auth_client.post('/upload', data=upload_data, content_type='multipart/form-data', follow_redirects=True)

    with app.app_context():
        file_record = File.query.filter_by(original_filename='confidential.txt').first()
        file_id = file_record.id

    # 2. Generate share token
    share_response = auth_client.post(f'/share/generate/{file_id}', follow_redirects=True)
    assert share_response.status_code == 200

    with app.app_context():
        from models.models import db
        updated_file = db.session.get(File, file_id)
        assert updated_file.share_token is not None
        share_token = updated_file.share_token

    # 3. Anonymous client downloads file using public share token
    public_response = client.get(f'/share/{share_token}')
    assert public_response.status_code == 200
    assert public_response.data == b'Shared secret report'
    public_response.close()


def test_open_redirect_blocked_on_login(client, app):
    """External redirect URLs in next parameter should be ignored."""
    with app.app_context():
        user = User(name='Redirect Test', email='redir@example.com')
        user.set_password('StrongPass123!')
        from models.models import db
        db.session.add(user)
        db.session.commit()

    resp = client.post('/login?next=https://evil.example/phish', data={
        'email': 'redir@example.com',
        'password': 'StrongPass123!',
    }, follow_redirects=False)
    assert resp.status_code == 302
    assert 'evil.example' not in resp.headers['Location']
    assert '/dashboard' in resp.headers['Location']

    resp_bs = client.post('/login?next=/\\evil.example/phish', data={
        'email': 'redir@example.com',
        'password': 'StrongPass123!',
    }, follow_redirects=False)
    assert resp_bs.status_code == 302
    assert 'evil.example' not in resp_bs.headers['Location']


def test_upload_dotfile_does_not_crash(auth_client):
    """Uploading filenames reduced to extension-only by secure_filename should fail cleanly."""
    data = {'file': (io.BytesIO(b'%PDF-1.4'), '..pdf')}
    resp = auth_client.post('/upload', data=data, content_type='multipart/form-data', follow_redirects=True)
    assert resp.status_code == 200
    assert b'Invalid filename.' in resp.data


def test_security_headers_present(client):
    """Responses should carry basic clickjacking and MIME-sniffing protections."""
    resp = client.get('/health')
    assert resp.headers.get('X-Content-Type-Options') == 'nosniff'
    assert resp.headers.get('X-Frame-Options') == 'SAMEORIGIN'


def test_delete_form_avoids_inline_js_injection(auth_client):
    """Malicious filenames must not be interpolated into inline onsubmit JS."""
    data = {'file': (io.BytesIO(b'xss check'), "x');alert(1);'.txt")}
    upload_resp = auth_client.post('/upload', data=data, content_type='multipart/form-data', follow_redirects=True)
    assert upload_resp.status_code == 200
    assert b'uploaded successfully' in upload_resp.data

    page = auth_client.get('/files')
    html = page.get_data(as_text=True)
    assert 'onsubmit=' not in html
    assert 'class="delete-file-form"' in html
    assert 'data-filename=' in html


def test_csrf_enforced_when_enabled(auth_client, app):
    """POST routes reject missing CSRF tokens and accept rendered form tokens."""
    app.config['WTF_CSRF_ENABLED'] = True
    try:
        blocked = auth_client.post('/profile', data={'name': 'Mallory'})
        assert blocked.status_code == 403

        page = auth_client.get('/files').get_data(as_text=True)
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', page)
        assert match is not None
        token = match.group(1)

        ok_profile = auth_client.post('/profile', data={'name': 'Updated Name', 'csrf_token': token})
        assert ok_profile.status_code == 302

        ok_upload = auth_client.post(
            '/upload',
            data={'csrf_token': token, 'file': (io.BytesIO(b'csrf upload'), 'csrf.txt')},
            content_type='multipart/form-data',
            follow_redirects=True,
        )
        assert ok_upload.status_code == 200
        assert b'uploaded successfully' in ok_upload.data
    finally:
        app.config['WTF_CSRF_ENABLED'] = False
