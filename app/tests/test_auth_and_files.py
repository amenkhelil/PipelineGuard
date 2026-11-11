"""
Automated unit & integration tests for authentication and file sharing workflows.
"""
import io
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
