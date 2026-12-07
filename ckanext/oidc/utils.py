"""OIDC utility functions and configuration helpers"""

import os
import logging
from typing import Optional, Any, Dict
from urllib.parse import urlsplit, urlunsplit

from ckan.common import config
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


def get_site_url() -> str:
    """Return CKAN's public base URL, including its configured mount path."""
    site_url = os.environ.get('CKAN_SITE_URL') or config.get('ckan.site_url')
    if not site_url:
        raise ValueError("CKAN_SITE_URL (ckan.site_url) must be configured")

    parsed_url = urlsplit(site_url.strip())
    if (
        parsed_url.scheme not in ('http', 'https')
        or not parsed_url.netloc
        or parsed_url.query
        or parsed_url.fragment
    ):
        raise ValueError("CKAN_SITE_URL must be an absolute HTTP or HTTPS URL")

    root_path = os.environ.get('CKAN__ROOT_PATH')
    if root_path is None:
        root_path = config.get('root_path', '')
    root_path = (root_path or '').strip()
    root_path = root_path.replace('{{LANG}}', '')
    parsed_root_path = urlsplit(root_path)
    if (
        parsed_root_path.scheme
        or parsed_root_path.netloc
        or parsed_root_path.query
        or parsed_root_path.fragment
    ):
        raise ValueError("CKAN__ROOT_PATH must be a URL path")
    if '{{' in root_path or '}}' in root_path:
        raise ValueError("CKAN__ROOT_PATH must not contain unresolved template placeholders")

    root_parts = [part for part in parsed_root_path.path.split('/') if part]
    site_parts = [part for part in parsed_url.path.split('/') if part]
    if root_parts and site_parts[-len(root_parts):] != root_parts:
        site_parts.extend(root_parts)

    path = '/' + '/'.join(site_parts) if site_parts else ''
    return urlunsplit((parsed_url.scheme, parsed_url.netloc, path, '', '')).rstrip('/')


def get_redirect_uri(came_from: Optional[str] = None) -> str:
    """
    Get the OIDC redirect URI.

    Args:
        came_from: Optional URL to return to after authentication

    Returns:
        The redirect URI for OIDC callback
    """
    redirect_uri = get_oidc_config('redirect_uri')
    if redirect_uri:
        return redirect_uri

    return f"{get_site_url()}/oidc/callback"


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
        'client_secret',
        'invite_email',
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