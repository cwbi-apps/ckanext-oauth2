"""OIDC Authenticator for user provisioning and management"""

import logging
import secrets
from typing import Optional, Dict, Any, List, Tuple
import hashlib
import re

import ckan.model as model
import ckan.plugins.toolkit as toolkit
from ckan.common import g, login_user as ckan_login_user
from flask import session as flask_session

from .utils import get_oidc_config

log = logging.getLogger(__name__)


class OIDCAuthenticator:
    """Handle user authentication and provisioning from OIDC claims."""

    def __init__(self):
        self.username_claim = get_oidc_config('username_claim', 'preferred_username')
        self.email_claim = get_oidc_config('email_claim', 'email')
        self.fullname_claim = get_oidc_config('fullname_claim', 'name')
        self.groups_claim = get_oidc_config('groups_claim', 'groups')
        self.sysadmin_groups = [
            group.strip()
            for group in get_oidc_config('sysadmin_groups', '').split(',')
            if group.strip()
        ]
        self.sysadmin_roles = [
            role.strip()
            for role in get_oidc_config('sysadmin_roles', '').split(',')
            if role.strip()
        ]
        self.default_organization = get_oidc_config('default_organization')
        # Default to False for security - require explicit enabling
        self.auto_provision_users = toolkit.asbool(
            get_oidc_config('auto_provision_users', False)
        )

    def provision_user(
        self,
        claims: Dict[str, Any],
        access_token: Optional[str] = None,
        access_token_claims: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Optional[model.User], bool]:
        """
        Provision or update a user based on OIDC claims.

        Args:
            claims: ID token claims or userinfo response
            access_token: Optional access token for additional API calls
            access_token_claims: Validated claims from the access token

        Returns:
            A tuple of the user object (or None if provisioning failed) and
            whether this call created the user
        """
        log.debug("Received OIDC claims: %s", claims)
        log.debug("Using username_claim: %s", self.username_claim)
        username = self._get_username_from_claims(claims)
        email = claims.get(self.email_claim, '')
        fullname = claims.get(self.fullname_claim, '')
        groups = claims.get(self.groups_claim, [])
        client_roles = self._get_client_roles(access_token_claims or {})

        if not username:
            log.error("No username found in OIDC claims")
            return None, False

        user = self._get_user(username, email)
        user_was_created = False

        if user:
            user = self._update_user(user, email, fullname, groups)
        elif self.auto_provision_users:
            user = self._create_user(username, email, fullname, groups)
            user_was_created = user is not None
        else:
            log.warning("User %s not found and auto-provisioning is disabled", username)
            return None, False

        if user:
            self._mark_oidc_user(user)
            self._process_group_memberships(user, groups)
            self._update_sysadmin_status(user, groups, client_roles)

        return user, user_was_created

    def _get_client_roles(self, access_token_claims: Dict[str, Any]) -> List[str]:
        """Get this Keycloak client’s roles from the validated access token."""
        resource_access = access_token_claims.get('resource_access', {})
        if not isinstance(resource_access, dict):
            log.warning("Invalid resource_access claim in OIDC access token")
            return []

        client_access = resource_access.get(get_oidc_config('client_id'), {})
        if not isinstance(client_access, dict):
            log.warning("Invalid client role claim in OIDC access token")
            return []

        roles = client_access.get('roles', [])
        if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
            log.warning("Invalid client roles claim in OIDC access token")
            return []

        return roles

    def _mark_oidc_user(self, user: model.User) -> None:
        """Persist the OIDC-managed marker without replacing other plugin data."""
        plugin_extras = dict(user.plugin_extras or {})
        oidc_extras = dict(plugin_extras.get('ckanext_oidc') or {})
        if oidc_extras.get('managed') is True:
            return

        oidc_extras['managed'] = True
        plugin_extras['ckanext_oidc'] = oidc_extras
        user.plugin_extras = plugin_extras
        model.Session.add(user)
        model.Session.commit()

    def login_user(self, user: model.User) -> None:
        """
        Log in a user to CKAN.

        Args:
            user: User object to log in
        """
        ckan_login_user(user)

        # Required for immediate use in current request
        g.user = user.name
        g.userobj = user
        flask_session['ckan_user_id'] = user.id
        flask_session.permanent = True

        log.info("User %s logged in via OIDC", user.name)
        log.debug("Session after login: g.user=%s, g.userobj=%s, session_user_id=%s", getattr(g, 'user', None), getattr(g, 'userobj', None), flask_session.get('ckan_user_id'))

    def _get_username_from_claims(self, claims: Dict[str, Any]) -> Optional[str]:
        """
        Extract and sanitize username from claims.
        Note: CKAN usernames must be alphanumeric + underscore/dash only.

        Args:
            claims: OIDC claims

        Returns:
            CKAN-compatible username (sanitized)
        """
        username = claims.get(self.username_claim)
        log.debug("Raw username from %s: %s", self.username_claim, username)
        if not username:
            # Fallback when preferred claim is missing
            username = claims.get('sub')
            log.debug("Fallback to sub claim: %s", username)

        if username:
            username = username.lower()

            # CKAN requires: lowercase alphanumeric (ascii) characters and these symbols: -_
            username = re.sub(r'[@\.]', '_', username)
            username = re.sub(r'[^a-z0-9_\-]', '_', username)
            username = re.sub(r'^[_\-]+', '', username)
            username = username[:100]

        log.debug("Final sanitized username: %s", username)
        return username

    def _get_user(self, username: str, email: str) -> Optional[model.User]:
        """
        Get existing user by username or email.

        Args:
            username: Username to search for
            email: Email to search for

        Returns:
            User object or None
        """
        user = model.User.get(username)
        if user:
            return user
        if email:
            user = model.User.by_email(email)
            if user:
                return user

        return None

    def _create_user(self, username: str, email: str, fullname: str, groups: List[str]) -> Optional[model.User]:
        """
        Create a new user.

        Args:
            username: Username for the new user
            email: Email address
            fullname: Full name
            groups: List of group names from OIDC

        Returns:
            Created user object or None
        """
        try:
            # SSO users need a password but won't use it
            password = secrets.token_urlsafe(32)
            user_data = {
                'name': username,
                'email': email,
                'fullname': fullname or username,
                'password': password,
            }

            context = {'ignore_auth': True}
            user_dict = toolkit.get_action('user_create')(context, user_data)

            user = model.User.get(user_dict['id'])
            log.info("Created new user: %s", username)

            return user

        except toolkit.ValidationError as e:
            log.exception("Validation error creating user %s", username)
            return None
        except Exception as e:
            log.exception("Unexpected error creating user %s", username)
            return None

    def _update_user(self, user: model.User, email: str, fullname: str, groups: List[str]) -> model.User:
        """
        Update an existing user's information.

        Args:
            user: User object to update
            email: New email address
            fullname: New full name
            groups: List of group names from OIDC

        Returns:
            Updated user object
        """
        try:
            update_needed = False
            # Always include email in user_data (required by CKAN's user_update)
            user_data = {
                'id': user.id,
                'email': email or user.email  # Use new email or keep existing
            }

            if email and user.email != email:
                update_needed = True

            if fullname and user.fullname != fullname:
                user_data['fullname'] = fullname
                update_needed = True

            if update_needed:
                context = {'ignore_auth': True, 'user': user.name}
                toolkit.get_action('user_update')(context, user_data)
                log.info("Updated user information for: %s", user.name)

            return user

        except toolkit.ValidationError as e:
            log.exception("Validation error updating user %s", user.name)
            return user
        except Exception as e:
            log.exception("Unexpected error updating user %s", user.name)
            return user

    def _process_group_memberships(self, user: model.User, groups: List[str]) -> None:
        """
        Process group memberships from OIDC claims.

        Args:
            user: User object
            groups: List of group names from OIDC
        """
        if not groups:
            return

        try:
            context = {'ignore_auth': True, 'user': user.name}

            for group_name in groups:
                org_name = re.sub(r'[^a-z0-9_\-]', '_', group_name.lower())[:100]

                try:
                    org = toolkit.get_action('organization_show')(
                        context, {'id': org_name}
                    )
                except toolkit.ObjectNotFound:
                    # Auto-create organizations if enabled
                    if toolkit.asbool(get_oidc_config('auto_create_organizations', False)):
                        org_data = {
                            'name': org_name,
                            'title': group_name,
                            'description': 'Organization from OIDC group: %s' % group_name
                        }
                        org = toolkit.get_action('organization_create')(context, org_data)
                        log.info("Created organization: %s", org_name)
                    else:
                        continue

                members = toolkit.get_action('member_list')(
                    context, {'id': org['id'], 'object_type': 'user'}
                )

                user_ids = [member[0] for member in members]
                if user.id not in user_ids:
                    member_data = {
                        'id': org['id'],
                        'username': user.name,
                        'role': 'member'
                    }
                    toolkit.get_action('organization_member_create')(context, member_data)
                    log.info("Added user %s to organization %s", user.name, org_name)

            if self.default_organization:
                try:
                    org = toolkit.get_action('organization_show')(
                        context, {'id': self.default_organization}
                    )
                    members = toolkit.get_action('member_list')(
                        context, {'id': org['id'], 'object_type': 'user'}
                    )
                    user_ids = [member[0] for member in members]

                    if user.id not in user_ids:
                        member_data = {
                            'id': org['id'],
                            'username': user.name,
                            'role': 'member'
                        }
                        toolkit.get_action('organization_member_create')(context, member_data)
                        log.info("Added user %s to default organization %s", user.name, self.default_organization)

                except toolkit.ObjectNotFound:
                    log.warning("Default organization %s not found", self.default_organization)

        except (toolkit.ObjectNotFound, toolkit.ValidationError) as e:
            log.exception("Error processing group memberships for user %s", user.name)
        except Exception as e:
            log.exception("Unexpected error processing group memberships for user %s", user.name)
            raise

    def _update_sysadmin_status(
        self,
        user: model.User,
        groups: List[str],
        roles: Optional[List[str]] = None,
    ) -> None:
        """
        Update user's sysadmin status based on OIDC groups or client roles.

        Args:
            user: User object
            groups: List of group names from OIDC
            roles: List of client roles from the access token
        """
        if not self.sysadmin_groups and not self.sysadmin_roles:
            return

        try:
            should_be_sysadmin = (
                any(group in self.sysadmin_groups for group in groups)
                or any(role in self.sysadmin_roles for role in (roles or []))
            )

            if should_be_sysadmin and not user.sysadmin:
                user.sysadmin = True
                model.Session.add(user)
                model.Session.commit()
                log.info("Granted sysadmin rights to user: %s", user.name)
            elif not should_be_sysadmin and user.sysadmin:
                # Revoke if configured to sync sysadmin status with OIDC groups
                if toolkit.asbool(get_oidc_config('revoke_sysadmin_on_missing_group', False)):
                    user.sysadmin = False
                    model.Session.add(user)
                    model.Session.commit()
                    log.info("Revoked sysadmin rights from user: %s", user.name)

        except Exception as e:
            log.exception("Failed to update sysadmin status for user %s", user.name)
            raise