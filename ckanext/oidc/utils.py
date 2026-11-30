"""OIDC utility functions and configuration helpers"""

import os
import logging
from typing import Optional, Any, Dict
from urllib.parse import urlsplit, urlunsplit

from ckan.common import config
from flask import has_request_context, request
import ckan.plugins.toolkit as toolkit

log = logging.getLogger(__name__)


def get_oidc_config(key: str, default: Any = None) -> Any:
    """
    Get OIDC configuration value with fallback to environment variable.
    Priority: ENV > INI > default

    Args:
        key: Configuration key (without prefix)
        default: Default value if not configured

    Returns:
        Configuration value
    """
    # Priority: ENV > INI > default
    env_key = f'CKAN__CKANEXT__OIDC__{key.upper()}'
    env_value = os.environ.get(env_key)
    if env_value is not None and env_value != '':
        return env_value

    config_key = f'ckanext.oidc.{key}'
    return config.get(config_key, default)


def is_oidc_enabled() -> bool:
    """Check if OIDC authentication is enabled."""
    return toolkit.asbool(get_oidc_config('enabled', False))


def is_oidc_user(user: Any) -> bool:
    """Return whether a CKAN user is managed by this OIDC extension."""
    plugin_extras = getattr(user, 'plugin_extras', None) or {}
    marker = plugin_extras.get('ckanext_oidc')
    return isinstance(marker, dict) and marker.get('managed') is True


def _get_request_language() -> str:
    if has_request_context():
        language = request.environ.get('CKAN_LANG')
        if language:
            return language
    return config.get('ckan.locale_default') or 'en'


def _get_root_path_template() -> list[str]:
    root_path = str(config.get('ckan.root_path', '') or '').strip()
    return [segment for segment in root_path.split('/') if segment]


def get_root_path() -> str:
    """Resolve the public CKAN path prefix configured for OIDC redirects."""
    segments = _get_root_path_template()
    if not segments:
        return ''

    segments = [
        _get_request_language() if segment == '{{LANG}}' else segment
        for segment in segments
    ]
    return '/' + '/'.join(segments) if segments else ''


def _add_path_prefix(
    url: str, root_path: str, strip_language: Optional[str] = None
) -> str:
    if not root_path and not strip_language:
        return url

    parts = urlsplit(url)
    if parts.path and not parts.path.startswith('/'):
        return url

    root_segments = [segment for segment in root_path.split('/') if segment]
    path = parts.path or '/'
    path_segments = [segment for segment in path.split('/') if segment]
    if path_segments[:len(root_segments)] == root_segments:
        remaining_segments = path_segments[len(root_segments):]
        if not strip_language or remaining_segments[:1] != [strip_language]:
            return url
        path_segments = root_segments + remaining_segments[1:]
    else:
        if (
            strip_language
            and root_segments
            and root_segments[-1] == strip_language
            and path_segments[:1] == [strip_language]
        ):
            path_segments = path_segments[1:]

        shared_segments = 0
        while (
            shared_segments < min(len(root_segments), len(path_segments))
            and root_segments[shared_segments] == path_segments[shared_segments]
        ):
            shared_segments += 1
        path_segments = root_segments + path_segments[shared_segments:]

    rooted_path = '/' + '/'.join(path_segments)
    if path.endswith('/') and not rooted_path.endswith('/'):
        rooted_path += '/'

    return urlunsplit((
        parts.scheme,
        parts.netloc,
        rooted_path,
        parts.query,
        parts.fragment,
    ))


def add_root_path(url: str) -> str:
    """Add the configured public path prefix to a URL without duplicating it."""
    return _add_path_prefix(url, get_root_path())


def get_keycloak_base_url() -> Optional[str]:
    """Build the complete Keycloak OIDC base URL."""
    provider_url = get_oidc_config('provider_url')
    realm = get_oidc_config('realm')
    if provider_url and realm:
        return f"{provider_url}/realms/{realm}"
    return None


def get_oidc_endpoints() -> Dict[str, str]:
    """Get all OIDC endpoint URLs."""
    base_url = get_keycloak_base_url()
    if not base_url:
        return {}

    oidc_base = f"{base_url}/protocol/openid-connect"

    # Allow custom end_session_endpoint to be configured
    custom_logout_endpoint = get_oidc_config('end_session_endpoint')

    return {
        'issuer': base_url,
        'authorization': f"{oidc_base}/auth",
        'token': f"{oidc_base}/token",
        'userinfo': f"{oidc_base}/userinfo",
        'logout': custom_logout_endpoint or f"{oidc_base}/logout",
        'jwks': f"{oidc_base}/certs",
        'introspection': f"{oidc_base}/token/introspect",
    }


def get_redirect_uri(came_from: Optional[str] = None) -> str:
    """
    Get the OIDC redirect URI.

    Args:
        came_from: Optional URL to return to after authentication

    Returns:
        The redirect URI for OIDC callback
    """
    redirect_uri = get_oidc_config('redirect_uri')
    root_path_template = _get_root_path_template()
    has_language_segment = '{{LANG}}' in root_path_template
    callback_root_segments = [
        segment for segment in root_path_template if segment != '{{LANG}}'
    ]
    callback_root_path = (
        '/' + '/'.join(callback_root_segments)
        if callback_root_segments else ''
    )
    callback_language = (
        _get_request_language() if has_language_segment else None
    )

    if redirect_uri:
        redirect_uri = redirect_uri.replace('{{LANG}}', '')
        return _add_path_prefix(
            redirect_uri, callback_root_path, callback_language
        )

    site_url = config.get('ckan.site_url', '').rstrip('/')
    return (
        f"{_add_path_prefix(site_url, callback_root_path, callback_language).rstrip('/')}"
        "/oidc/callback"
    )


def validate_oidc_config() -> tuple[bool, list[str]]:
    """
    Validate required OIDC configuration.

    Returns:
        Tuple of (is_valid, list_of_missing_configs)
    """
    if not is_oidc_enabled():
        return True, []

    required_configs = [
        'provider_url',
        'realm',
        'client_id',
        'client_secret'
    ]

    missing_configs = []
    for config_key in required_configs:
        if not get_oidc_config(config_key):
            missing_configs.append(config_key)

    return len(missing_configs) == 0, missing_configs


def get_post_login_url(default: str = '/') -> str:
    """
    Get the URL to redirect to after successful login.

    Args:
        default: Default URL if no came_from parameter

    Returns:
        URL to redirect to
    """
    came_from = toolkit.request.params.get('came_from',
                                          toolkit.request.args.get('came_from', default))

    # Prevent open redirect vulnerabilities
    if not came_from or not came_from.startswith('/'):
        came_from = default

    return came_from


def generate_state_token() -> str:
    """Generate a secure state token for CSRF protection."""
    import secrets
    return secrets.token_urlsafe(32)


def store_state_token(state: str, session: Any) -> None:
    """Store state token in session for verification."""
    session['oidc_state'] = state


def verify_state_token(state: str, session: Any) -> bool:
    """Verify state token matches the one in session."""
    stored_state = session.pop('oidc_state', None)
    return stored_state == state