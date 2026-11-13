"""
Pytest configuration and fixtures for the SecureShare Flask application.
"""
import os
import shutil
import sys
import tempfile
import pytest

# Ensure app directory is importable
app_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if app_dir not in sys.path:
    sys.path.insert(0, app_dir)

os.environ['DATABASE_URL'] = 'sqlite:///:memory:'

from app import app as flask_app  # noqa: E402
from models.models import db, User  # noqa: E402


@pytest.fixture
def app():
    """Create and configure a clean Flask application instance for each test."""
    temp_upload_dir = tempfile.mkdtemp()

    flask_app.config.update({
        'TESTING': True,
        'SQLALCHEMY_DATABASE_URI': 'sqlite:///:memory:',
        'SQLALCHEMY_TRACK_MODIFICATIONS': False,
        'SECRET_KEY': 'test-secret-key-for-pipelineguard',
        'UPLOAD_FOLDER': temp_upload_dir,
        'WTF_CSRF_ENABLED': False
    })

    with flask_app.app_context():
        db.create_all()
        yield flask_app
        db.session.remove()
        db.drop_all()

    # Clean up temporary upload folder
    shutil.rmtree(temp_upload_dir, ignore_errors=True)


@pytest.fixture
def client(app):
    """A test client for making HTTP requests."""
    return app.test_client()


@pytest.fixture
def auth_client(client, app):
    """A test client pre-authenticated with a standard test user."""
    with app.app_context():
        test_user = User(name='Test Engineer', email='engineer@pipelineguard.local')
        test_user.set_password('Secur3P@ssw0rd!')
        db.session.add(test_user)
        db.session.commit()

    # Log in
    client.post('/login', data={
        'email': 'engineer@pipelineguard.local',
        'password': 'Secur3P@ssw0rd!'
    }, follow_redirects=True)

    return client
