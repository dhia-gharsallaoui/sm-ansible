#!/usr/bin/env python

# (c) 2024, Bitwarden <hello@bitwarden.com>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)

from __future__ import absolute_import, division, print_function

__metaclass__ = type

DOCUMENTATION = """
name: lookup
author:
  - Bitwarden (@bitwarden) <hello@bitwarden.com>
version_added: "1.0.0"
short_description: Lookup secrets from Bitwarden Secrets Manager
description:
  - This lookup returns a secret from Bitwarden Secrets Manager.
  - A secret can be addressed by its ID (a UUID) or by its name, which Secrets Manager calls its key.
  - Looking a secret up by name lists the secrets the machine account can read (names and IDs only, never
    values) and then fetches the one that matches. Names are matched exactly and case-sensitively.
  - Secrets Manager does not require names to be unique. A name that matches more than one secret is an
    error, never a guess; use O(project) to narrow it down, or the secret ID.
options:
  _terms:
    description:
      - One or more secret IDs or secret names to look up.
      - A term that is a UUID is treated as an ID, anything else as a name. Use O(by) to override that.
    required: True
  by:
    description:
      - How to interpret the terms.
      - V(auto) treats a UUID as a secret ID and anything else as a secret name.
      - V(id) requires every term to be a secret ID.
      - V(key) treats every term as a secret name, even one that looks like a UUID.
    default: auto
    choices: [auto, id, key]
    required: False
    type: string
    version_added: "1.1.0"
  organization_id:
    description:
      - ID of the organization that owns the secrets. Only used when looking a secret up by name.
      - When omitted it is read from the token issued for the access token, which costs one extra request
        to the identity server per Ansible process.
    env:
      - name: BWS_ORGANIZATION_ID
    ini:
      - section: bitwarden_secrets
        key: organization_id
    required: False
    type: string
    version_added: "1.1.0"
  project:
    description:
      - Name or ID of a project. Only secrets in this project are considered when looking a secret up by
        name. Not allowed together with a secret ID.
    required: False
    type: string
    version_added: "1.1.0"
  access_token:
    description:
      - Access token to use.
      - One of O(access_token) or O(access_token_file) is required.
    env:
      - name: BWS_ACCESS_TOKEN
    required: False
    type: string
  access_token_file:
    description:
      - Path of a file holding the access token, read when O(access_token) is not set.
      - Keeps the token out of the environment, the playbook and the shell history. The file must not be
        readable by other users.
    env:
      - name: BWS_ACCESS_TOKEN_FILE
    ini:
      - section: bitwarden_secrets
        key: access_token_file
    required: False
    type: path
    version_added: "1.1.0"
  base_url:
    description: Base url to use. If provided, api_url and identity_url will be ignored.
    default: https://vault.bitwarden.com
    env:
      - name: BWS_BASE_URL
        version_added: "1.1.0"
    ini:
      - section: bitwarden_secrets
        key: base_url
        version_added: "1.1.0"
    required: False
    type: string
  api_url:
    description: API url to use. If provided, identity_url must also be provided.
    default: https://api.bitwarden.com
    required: False
    type: string
  identity_url:
    description: Identity url to use. If provided, api_url must also be provided.
    default: https://identity.bitwarden.com
    required: False
    type: string
  state_file_dir:
    description: Directory to store state file for authentication.
    default: ~/.config/bitwarden-sm-ansible
    required: False
    type: string
  field:
    description: Field to return from the secret.
    default: value
    required: False
    type: string
"""

EXAMPLES = """
- name: Lookup a secret
  ansible.builtin.debug:
    msg: "{{ lookup('bitwarden.secrets.lookup', 'cdc0a886-6ad6-4136-bfd4-b04f01149173') }}"
- name: Get the note value for a secret
  ansible.builtin.debug:
    msg: "{{ lookup('bitwarden.secrets.lookup', 'cdc0a886-6ad6-4136-bfd4-b04f01149173', field='note') }}"
- name: Lookup a secret using a custom access token
  ansible.builtin.debug:
    msg: "{{ lookup('bitwarden.secrets.lookup', 'cdc0a886-6ad6-4136-bfd4-b04f01149173', access_token='<your-access-token>') }}"
- name: Lookup a secret by its name
  ansible.builtin.debug:
    msg: "{{ lookup('bitwarden.secrets.lookup', 'database.production.password') }}"
- name: Lookup a secret by its name when the same name exists in several projects
  ansible.builtin.debug:
    msg: "{{ lookup('bitwarden.secrets.lookup', 'DATABASE_PASSWORD', project='production') }}"
- name: Lookup several secrets at once
  ansible.builtin.debug:
    msg: "{{ lookup('bitwarden.secrets.lookup', 'smtp.username', 'smtp.password', wantlist=True) }}"
- name: Lookup a secret whose name happens to be a UUID
  ansible.builtin.debug:
    msg: "{{ lookup('bitwarden.secrets.lookup', '7c9e6679-7425-40de-944b-e07fc1f90ae7', by='key') }}"
- name: Use a state file for authentication
  ansible.builtin.debug:
    msg: "{{ lookup('bitwarden.secrets.lookup', 'cdc0a886-6ad6-4136-bfd4-b04f01149173', state_file_dir='~/.config/bitwarden-sm-ansible') }}"
"""

RETURN = """
_list:
  description: Value of each requested secret, in the order the terms were given
  type: list
  elements: str
"""

import base64
import json
import os
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen
import uuid

from ansible.errors import AnsibleError, AnsibleLookupError
from ansible.plugins.lookup import LookupBase
from ansible.utils.display import Display

display = Display()

try:
    from bitwarden_sdk import (
        BitwardenClient,
        DeviceType,
        client_settings_from_dict,
        SecretResponse,
    )
except ImportError as bitwarden_sdk:
    BW_SDK_IMPORT_ERROR = bitwarden_sdk
else:
    BW_SDK_IMPORT_ERROR = None

if BW_SDK_IMPORT_ERROR:
    raise AnsibleError(
        "The bitwarden.secrets.lookup plugin requires the following python modules: 'bitwarden-sdk'."
    )

# default URLs
BITWARDEN_BASE_URL: str = "https://vault.bitwarden.com"
BITWARDEN_API_URL: str = "https://api.bitwarden.com"
BITWARDEN_IDENTITY_URL: str = "https://identity.bitwarden.com"

# errors
NO_SECRET_ID_ERROR: str = "No secret ID provided"
API_IDENTITY_URL_ERROR: str = (
    "You must provide either a base_url, or an api_url AND identity_url. "
    "You provided: api_url: {}, identity_url: {}"
)
INVALID_FIELD_ERROR: str = (
    "Invalid field: '{}'. Update this value to be one of the following: "
    "id, organizationId, projectId, key, value, note, creationDate, revisionDate"
)
INVALID_SECRET_ID_ERROR: str = "Invalid secret ID, '{}'. The secret ID must be a UUID"
INVALID_URL_ERROR: str = (
    "URL must start with http:// or https://, the provided {} URL is: '{}'"
)
SECRET_LOOKUP_ERROR: str = (
    "The requested secret could not be found: '{}' "
    "Please ensure that the machine account has access to the secret UUID provided. "
    "Original error: {}"
)
STATE_FILE_DIR_ERROR: str = (
    "The state file directory specified could not be created: '{}' "
    "Please ensure that you have permission to create a directory at {}"
)
LOGIN_ACCESS_TOKEN_ERROR: str = "Failed to login with access token: '{}'"
INVALID_TERM_ERROR: str = (
    "Invalid secret reference: {!r}. Each term must be a non-empty string holding a secret ID or a secret name"
)
INVALID_BY_ERROR: str = "Invalid value for 'by': '{}'. It must be one of: auto, id, key"
INVALID_ORGANIZATION_ID_ERROR: str = (
    "Invalid organization ID, '{}'. The organization ID must be a UUID"
)
PROJECT_WITH_SECRET_ID_ERROR: str = (
    "The 'project' option only applies when a secret is looked up by name, "
    "but '{}' is a secret ID. Remove 'project', or pass by='key' if this is a secret name"
)
ACCESS_TOKEN_FILE_ERROR: str = "Could not read the access token file '{}': {}"
ACCESS_TOKEN_FILE_MODE_ERROR: str = (
    "The access token file '{}' is readable by other users (mode {}). "
    "Restrict it, for example with: chmod 600 {}"
)
ACCESS_TOKEN_FILE_EMPTY_ERROR: str = "The access token file '{}' is empty"
ORGANIZATION_DISCOVERY_ERROR: str = (
    "Could not determine the organization ID from the access token, which is needed to look a secret up "
    "by name. Set the 'organization_id' option or the BWS_ORGANIZATION_ID environment variable. "
    "Original error: {}"
)
SECRET_LIST_ERROR: str = (
    "Could not list the secrets of organization '{}', which is needed to look a secret up by name. "
    "Please ensure that the organization ID is correct. Original error: {}"
)
PROJECT_LIST_ERROR: str = (
    "Could not list the projects of organization '{}'. Original error: {}"
)
PROJECT_NOT_FOUND_ERROR: str = (
    "No project named '{}' is visible to this machine account. Visible projects: {}"
)
PROJECT_AMBIGUOUS_ERROR: str = (
    "More than one project is named '{}' ({}). Pass the project ID instead of its name"
)
SECRET_NAME_NOT_FOUND_ERROR: str = (
    "No secret named '{}' was found{}. Names are matched exactly and case-sensitively, and only secrets "
    "this machine account can read are visible.{}"
)
SECRET_NAME_AMBIGUOUS_ERROR: str = (
    "{} secrets are named '{}'{}: {}. Use the 'project' option to select one, or look it up by its ID"
)

# how long to wait for the identity server when discovering the organization ID
ORGANIZATION_DISCOVERY_TIMEOUT: int = 30

# warnings
DEPRECATED_ACCESS_TOKEN_LOGIN_WARNING: str = (
    "Using older `access_token_login()` method. Please update to the latest version of bitwarden-sdk."
)


def is_url(url: str) -> bool:
    try:
        result: urlparse = urlparse(url)
        return all([result.scheme in ["http", "https"], result.netloc])
    except ValueError:
        return False


def is_uuid(value) -> bool:
    """Whether value is a UUID in its canonical 8-4-4-4-12 form.

    uuid.UUID() alone is too permissive for telling an ID from a name: it also accepts 32 bare hex
    digits, braces and a urn: prefix, none of which Secrets Manager ever uses for an ID, but any of
    which could be somebody's secret name.
    """
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value.lower()
    except ValueError:
        return False


def read_access_token_file(path: str) -> str:
    """Return the access token stored in path, refusing a file other users can read."""
    path = os.path.expanduser(str(path))
    try:
        mode = os.stat(path).st_mode & 0o777
        if mode & 0o077:
            raise AnsibleError(
                ACCESS_TOKEN_FILE_MODE_ERROR.format(path, oct(mode)[2:], path)
            )
        with open(path, encoding="utf-8") as token_file:
            token = token_file.read().strip()
    except OSError as e:
        raise AnsibleError(ACCESS_TOKEN_FILE_ERROR.format(path, e.strerror)) from None
    if not token:
        raise AnsibleError(ACCESS_TOKEN_FILE_EMPTY_ERROR.format(path))
    return token


def organization_id_from_access_token(access_token, identity_url: str) -> str:
    """Read the organization ID out of the token the identity server issues for an access token.

    The SDK logs in with the same request but does not expose the result, and listing secrets needs
    the organization ID. The token is only read for that one claim; it is not verified here because
    nothing is trusted on the strength of it: a wrong ID simply fails the list request that follows.
    """
    body = urlencode(
        {
            "grant_type": "client_credentials",
            "scope": "api.secrets",
            "client_id": access_token.access_token_id,
            "client_secret": access_token.client_secret,
        }
    ).encode()
    request = Request(
        f"{identity_url}/connect/token",
        data=body,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "bitwarden/sm-ansible",
        },
    )
    try:
        with urlopen(request, timeout=ORGANIZATION_DISCOVERY_TIMEOUT) as response:
            token = json.loads(response.read())["access_token"]
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        organization_id = json.loads(base64.urlsafe_b64decode(payload))["organization"]
    except (URLError, OSError, ValueError, KeyError, IndexError, TypeError) as e:
        # never include the request or the response: both carry credentials
        raise AnsibleError(
            ORGANIZATION_DISCOVERY_ERROR.format(type(e).__name__)
        ) from None
    if not is_uuid(organization_id):
        raise AnsibleError(ORGANIZATION_DISCOVERY_ERROR.format("no organization claim"))
    return organization_id


# Per-process caches. A play evaluates the same lookup many times (variables are templated lazily,
# once per use and per host), so without these every evaluation would log in and list again. They
# hold clients, names and IDs only -- never a secret value -- and live as long as the process, which
# for Ansible is one run of a playbook (or one forked worker).
_CLIENT_CACHE: dict = {}
_ORGANIZATION_ID_CACHE: dict = {}
_SECRET_IDENTIFIER_CACHE: dict = {}
_PROJECT_CACHE: dict = {}


def clear_caches() -> None:
    for cache in (
        _CLIENT_CACHE,
        _ORGANIZATION_ID_CACHE,
        _SECRET_IDENTIFIER_CACHE,
        _PROJECT_CACHE,
    ):
        cache.clear()


def is_valid_field(field: str) -> bool:
    valid_fields = [
        "id",
        "organizationId",
        "projectId",
        "key",
        "value",
        "note",
        "creationDate",
        "revisionDate",
    ]
    return field in valid_fields


def validate_url(url: str, url_type: str) -> None:
    if not is_url(url):
        raise AnsibleError(INVALID_URL_ERROR.format(url_type, url))


def create_state_dir(state_file_dir: str) -> Path:
    try:
        state_file_dir = os.path.expanduser(state_file_dir)
        display.vv(f"Creating state directory: {state_file_dir}")
        state_dir = Path(state_file_dir)
        state_dir.mkdir(parents=True, exist_ok=True)
        return state_dir
    except PermissionError:
        raise AnsibleError(
            f"You do not have permission to create a directory at {state_file_dir}"
        )
    except OSError as e:
        raise AnsibleError(f"Could not create directory: {e}")
    except Exception as e:
        raise AnsibleError(f"An unexpected error occurred: {e}")


class AccessTokenInvalidError(Exception):
    pass


class AccessToken:
    # pylint: disable=used-before-assignment
    def __init__(self, access_token: str):
        self._access_token = access_token
        self._access_token_version = None
        self._access_token_id = None
        self._client_secret = None
        self._encryption_key = None
        self._parse_access_token()

    # pylint: enable=used-before-assignment

    def _parse_access_token(self):
        if not self._access_token:
            display.error("No access token provided")
            raise AccessTokenInvalidError("No access token provided")
        try:
            first_part, encryption_key = self._access_token.split(":")
            version, access_token_id, client_secret = first_part.split(".")
        except ValueError:
            display.error("Invalid access token format")
            raise AccessTokenInvalidError("Invalid access token format")

        if version != "0":
            display.error("Wrong access token version")
            raise AccessTokenInvalidError("Wrong access token version")

        try:
            uuid.UUID(access_token_id)
        except ValueError:
            display.error("Invalid access token UUID")
            raise AccessTokenInvalidError("Invalid access token UUID")

        try:
            self._encryption_key = base64.b64decode(encryption_key)
        except ValueError:
            display.error(
                "Invalid access token encryption key. Should be base64-encoded"
            )
            raise AccessTokenInvalidError(
                "Invalid access token encryption key. Should be base64-encoded"
            )

        if len(self._encryption_key) != 16:
            display.error("Invalid base64 length for encryption key")
            raise AccessTokenInvalidError("Invalid base64 length for encryption key")

        self._access_token_version = version
        self._access_token_id = access_token_id
        self._client_secret = client_secret

    @property
    def access_token_version(self) -> str:
        return self._access_token_version

    @property
    def access_token_id(self) -> str:
        return self._access_token_id

    @property
    def client_secret(self) -> str:
        return self._client_secret

    @property
    def encryption_key(self) -> bytes:
        return self._encryption_key

    @property
    def str(self) -> str:
        return self._access_token

    def __str__(self) -> str:
        return self._access_token


class LookupModule(LookupBase):
    def run(self, terms, variables=None, **kwargs) -> list[str]:
        # Set the options
        self.set_options(var_options=variables, direct=kwargs)

        # Get the options
        if not terms:
            raise AnsibleError("No secret_id provided")
        self.validate_terms(terms)

        by = self.get_option("by") or "auto"
        self.validate_by(by)

        field = self.get_option("field") or "value"
        self.validate_field(field)

        project = self.get_option("project")
        organization_id = self.get_option("organization_id")
        if organization_id:
            organization_id = str(organization_id).strip()
            self.validate_organization_id(organization_id)

        # Decide how each term is addressed before anything touches the network, so that a mistake in
        # the playbook is reported as such rather than as a failed request.
        references = []
        for term in terms:
            looked_up_by_id = by == "id" or (by == "auto" and is_uuid(term))
            if looked_up_by_id:
                self.validate_secret_id(term)
                if project:
                    raise AnsibleError(PROJECT_WITH_SECRET_ID_ERROR.format(term))
            references.append((term, looked_up_by_id))

        base_url = self.get_option("base_url")
        api_url = self.get_option("api_url")
        identity_url = self.get_option("identity_url")
        base_url, api_url, identity_url = self.sanitize_urls(
            base_url, api_url, identity_url
        )
        api_url, identity_url = self.get_urls(base_url, api_url, identity_url)
        self.validate_urls(api_url, identity_url)

        raw_access_token = self.get_option("access_token") or os.getenv(
            "BWS_ACCESS_TOKEN"
        )
        access_token_file = self.get_option("access_token_file")
        if not raw_access_token and access_token_file:
            display.vv(f"access_token_file: {access_token_file}")
            raw_access_token = read_access_token_file(access_token_file)
        access_token = AccessToken(raw_access_token)
        state_file_dir = self.get_option("state_file_dir")

        display.vv(f"terms: {terms}")
        display.vv(f"by: {by}")
        display.vv(f"field: {field}")
        display.vv(f"project: {project}")
        display.vv(f"base_url: {base_url}")
        display.vv(f"api_url: {api_url}")
        display.vv(f"identity_url: {identity_url}")
        display.vv(f"state_file_dir: {state_file_dir}")

        client = self.get_client(access_token, api_url, identity_url, state_file_dir)
        scope = (access_token.access_token_id, api_url, identity_url)

        results = []
        for term, looked_up_by_id in references:
            if looked_up_by_id:
                secret_id = term
            else:
                if not organization_id:
                    organization_id = self.get_organization_id(
                        access_token, identity_url, scope
                    )
                secret_id = self.resolve_secret_name(
                    client, scope, organization_id, term, project
                )
                display.vv(f"secret name '{term}' resolved to secret_id: {secret_id}")
            results.extend(self.fetch_secret_field(client, secret_id, field))
        return results

    @staticmethod
    def sanitize_urls(*args):
        sanitized_inputs = []
        for input_var in args:
            input_var = str(input_var).strip()
            input_var = input_var.rstrip("/")
            sanitized_inputs.append(input_var)
        return sanitized_inputs

    @staticmethod
    def get_urls(
        base_url: str = None, api_url: str = None, identity_url: str = None
    ) -> tuple[str, str]:
        if base_url != BITWARDEN_BASE_URL:
            api_url = f"{base_url}/api"
            identity_url = f"{base_url}/identity"
            return (api_url, identity_url)
        else:
            if (
                api_url != BITWARDEN_API_URL and identity_url == BITWARDEN_IDENTITY_URL
            ) or (
                api_url == BITWARDEN_API_URL and identity_url != BITWARDEN_IDENTITY_URL
            ):
                # unset the default URLs before throwing the error
                if api_url == BITWARDEN_API_URL:
                    api_url = None
                if identity_url == BITWARDEN_IDENTITY_URL:
                    identity_url = None
                raise AnsibleError(API_IDENTITY_URL_ERROR.format(api_url, identity_url))
            return (
                api_url,
                identity_url,
            )

    @staticmethod
    def validate_urls(api_url, identity_url) -> None:
        display.v("Parsing Bitwarden environment URL")
        validate_url(api_url, "API")
        validate_url(identity_url, "Identity")

    @staticmethod
    def validate_secret_id(secret_id) -> None:
        display.v("Parsing secret ID")
        try:
            uuid.UUID(secret_id)
        except ValueError as e:
            display.error(INVALID_SECRET_ID_ERROR.format(secret_id))
            raise AnsibleError(INVALID_SECRET_ID_ERROR.format(secret_id)) from e

    @staticmethod
    def validate_terms(terms) -> None:
        for term in terms:
            if not isinstance(term, str) or not term.strip():
                raise AnsibleError(INVALID_TERM_ERROR.format(term))

    @staticmethod
    def validate_by(by) -> None:
        if by not in ("auto", "id", "key"):
            raise AnsibleError(INVALID_BY_ERROR.format(by))

    @staticmethod
    def validate_organization_id(organization_id) -> None:
        if not is_uuid(organization_id):
            raise AnsibleError(INVALID_ORGANIZATION_ID_ERROR.format(organization_id))

    @staticmethod
    def get_organization_id(access_token, identity_url, scope) -> str:
        if scope not in _ORGANIZATION_ID_CACHE:
            display.v("Reading the organization ID from the access token")
            _ORGANIZATION_ID_CACHE[scope] = organization_id_from_access_token(
                access_token, identity_url
            )
        return _ORGANIZATION_ID_CACHE[scope]

    @staticmethod
    def list_secret_identifiers(client, scope, organization_id) -> list[dict]:
        cache_key = scope + (organization_id,)
        if cache_key not in _SECRET_IDENTIFIER_CACHE:
            display.v("Listing secret names")
            try:
                response = client.secrets().list(organization_id).to_dict()
                _SECRET_IDENTIFIER_CACHE[cache_key] = response["data"]["data"]
            except Exception as e:
                error_message = SECRET_LIST_ERROR.format(organization_id, e)
                display.error(error_message)
                raise AnsibleLookupError(error_message) from e
        return _SECRET_IDENTIFIER_CACHE[cache_key]

    @staticmethod
    def list_projects(client, scope, organization_id) -> list[dict]:
        cache_key = scope + (organization_id,)
        if cache_key not in _PROJECT_CACHE:
            display.v("Listing projects")
            try:
                response = client.projects().list(organization_id).to_dict()
                _PROJECT_CACHE[cache_key] = response["data"]["data"]
            except Exception as e:
                error_message = PROJECT_LIST_ERROR.format(organization_id, e)
                display.error(error_message)
                raise AnsibleLookupError(error_message) from e
        return _PROJECT_CACHE[cache_key]

    @staticmethod
    def resolve_project_id(client, scope, organization_id, project) -> str:
        project = str(project).strip()
        if is_uuid(project):
            return project.lower()
        projects = LookupModule.list_projects(client, scope, organization_id)
        matches = [str(p["id"]) for p in projects if p["name"] == project]
        if not matches:
            visible = ", ".join(sorted(p["name"] for p in projects)) or "none"
            raise AnsibleLookupError(PROJECT_NOT_FOUND_ERROR.format(project, visible))
        if len(matches) > 1:
            raise AnsibleLookupError(
                PROJECT_AMBIGUOUS_ERROR.format(project, ", ".join(sorted(matches)))
            )
        return matches[0]

    @staticmethod
    def resolve_secret_name(client, scope, organization_id, name, project=None) -> str:
        """Return the ID of the one secret called name, or raise. Never picks between several."""
        identifiers = LookupModule.list_secret_identifiers(
            client, scope, organization_id
        )
        project_id = None
        in_project = ""
        if project:
            project_id = LookupModule.resolve_project_id(
                client, scope, organization_id, project
            )
            in_project = f" in project '{project}'"

        def is_candidate(identifier) -> bool:
            if project_id is None:
                return True
            return project_id in [
                str(p).lower() for p in identifier.get("projectIds") or []
            ]

        candidates = [i for i in identifiers if is_candidate(i)]
        matches = [i for i in candidates if i["key"] == name]
        if len(matches) == 1:
            return str(matches[0]["id"])

        if not matches:
            hint = ""
            close = sorted(
                {
                    i["key"]
                    for i in candidates
                    if i["key"].strip().lower() == name.strip().lower()
                }
            )
            if close:
                hint = " Did you mean: " + ", ".join(repr(k) for k in close) + "?"
            elif project_id is not None and any(i["key"] == name for i in identifiers):
                hint = " A secret with that name exists in another project."
            error_message = SECRET_NAME_NOT_FOUND_ERROR.format(name, in_project, hint)
            display.error(error_message)
            raise AnsibleLookupError(error_message)

        described = ", ".join(
            sorted(
                "{} (projects: {})".format(
                    i["id"],
                    ", ".join(str(p) for p in i.get("projectIds") or []) or "none",
                )
                for i in matches
            )
        )
        error_message = SECRET_NAME_AMBIGUOUS_ERROR.format(
            len(matches), name, in_project, described
        )
        display.error(error_message)
        raise AnsibleLookupError(error_message)

    @staticmethod
    def validate_field(field) -> None:
        display.v("Validating field argument")
        if not is_valid_field(field):
            display.error(INVALID_FIELD_ERROR.format(field))
            raise AnsibleError(INVALID_FIELD_ERROR.format(field))

    @staticmethod
    def get_client(access_token, api_url, identity_url, state_file_dir):
        """Return a logged-in client, reusing the one this process already has for these settings."""
        cache_key = (access_token.access_token_id, api_url, identity_url)
        if cache_key in _CLIENT_CACHE:
            return _CLIENT_CACHE[cache_key]

        display.v("Authenticating with Bitwarden")
        client: BitwardenClient = BitwardenClient(
            client_settings_from_dict(
                {
                    "apiUrl": api_url,
                    "deviceType": DeviceType.SDK,
                    "identityUrl": identity_url,
                    "userAgent": "bitwarden/sm-ansible",
                }
            )
        )

        try:
            state_dir = create_state_dir(state_file_dir)
            state_file = str(state_dir / access_token.access_token_id)
            display.vv(f"state_file: {state_file}")
        except AnsibleError as e:
            display.error(STATE_FILE_DIR_ERROR.format(e, state_file_dir))
            raise AnsibleError(STATE_FILE_DIR_ERROR.format(e, state_file_dir)) from e

        try:
            try:
                client.auth().login_access_token(access_token.str, state_file)
            except AttributeError:
                display.warning(DEPRECATED_ACCESS_TOKEN_LOGIN_WARNING)
                client.access_token_login(access_token.str, state_file)
        except Exception as e:
            error_message = LOGIN_ACCESS_TOKEN_ERROR.format(e)
            display.error(error_message)
            raise AnsibleError(error_message) from e

        _CLIENT_CACHE[cache_key] = client
        return client

    @staticmethod
    def fetch_secret_field(client, secret_id, field) -> list[str]:
        try:
            secret: SecretResponse = client.secrets().get(secret_id)
            secret_data: str = secret.to_dict()["data"][field]
            return [secret_data]
        except Exception as e:
            error_message = SECRET_LOOKUP_ERROR.format(secret_id, e)
            display.error(error_message)
            raise AnsibleLookupError(error_message) from e

    @staticmethod
    def get_secret_data(
        access_token,
        secret_id,
        field,
        api_url,
        identity_url,
        state_file_dir,
    ) -> list[str]:
        client = LookupModule.get_client(
            access_token, api_url, identity_url, state_file_dir
        )
        return LookupModule.fetch_secret_field(client, secret_id, field)
