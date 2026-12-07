import unittest
import sys

sys.path.append("../..")
from plugins.lookup import lookup as plugin
from plugins.lookup.lookup import (
    AnsibleError,
    AnsibleLookupError,
    LookupModule,
    is_uuid,
)

ORG = "10e8cbfa-7bd2-4361-bd6f-b02e013f9c41"
PROD = "e325ea69-a3ab-4dff-836f-b02e013fe530"
STAGING = "1b7e3c09-5c1f-4d0e-9a55-b02e013fe531"
SCOPE = ("token-id", "https://api.example.com", "https://identity.example.com")

SECRETS = [
    {
        "id": "aaaaaaaa-0000-4000-8000-000000000001",
        "key": "smtp.password",
        "projectIds": [PROD],
    },
    {
        "id": "aaaaaaaa-0000-4000-8000-000000000002",
        "key": "DB_PASSWORD",
        "projectIds": [PROD],
    },
    {
        "id": "aaaaaaaa-0000-4000-8000-000000000003",
        "key": "DB_PASSWORD",
        "projectIds": [STAGING],
    },
    {"id": "aaaaaaaa-0000-4000-8000-000000000004", "key": "orphan", "projectIds": []},
    {"id": "aaaaaaaa-0000-4000-8000-000000000005", "key": "no-projects-field"},
    # a secret whose NAME is a UUID
    {
        "id": "aaaaaaaa-0000-4000-8000-000000000006",
        "key": "7c9e6679-7425-40de-944b-e07fc1f90ae7",
        "projectIds": [PROD],
    },
]
PROJECTS = [
    {"id": PROD, "name": "production"},
    {"id": STAGING, "name": "staging"},
    {"id": "1b7e3c09-5c1f-4d0e-9a55-b02e013fe532", "name": "twin"},
    {"id": "1b7e3c09-5c1f-4d0e-9a55-b02e013fe533", "name": "twin"},
]


class FakeResponse:
    def __init__(self, data):
        self._data = data

    def to_dict(self):
        return {"success": True, "data": self._data}


class FakeSecrets:
    def __init__(self, client):
        self.client = client

    def list(self, organization_id):
        self.client.calls.append(("secrets.list", organization_id))
        if self.client.fail_list:
            raise Exception("[404 Not Found] Resource not found.")
        return FakeResponse({"data": self.client.secrets_data})

    def get(self, secret_id):
        self.client.calls.append(("secrets.get", secret_id))
        for secret in self.client.secrets_data:
            if secret["id"] == secret_id:
                return FakeResponse(
                    {
                        "id": secret_id,
                        "key": secret["key"],
                        "value": "value-of-" + secret_id[-1],
                        "note": "a note",
                    }
                )
        raise Exception("[404 Not Found] Resource not found.")


class FakeProjects:
    def __init__(self, client):
        self.client = client

    def list(self, organization_id):
        self.client.calls.append(("projects.list", organization_id))
        return FakeResponse({"data": PROJECTS})


class FakeClient:
    def __init__(self, secrets_data=None, fail_list=False):
        self.secrets_data = SECRETS if secrets_data is None else secrets_data
        self.fail_list = fail_list
        self.calls = []

    def secrets(self):
        return FakeSecrets(self)

    def projects(self):
        return FakeProjects(self)

    def count(self, name):
        return len([c for c in self.calls if c[0] == name])


class TestIsUuid(unittest.TestCase):
    def test_canonical_uuid(self):
        self.assertTrue(is_uuid("cdc0a886-6ad6-4136-bfd4-b04f01149173"))
        self.assertTrue(is_uuid("CDC0A886-6AD6-4136-BFD4-B04F01149173"))

    def test_forms_uuid_parser_accepts_but_secrets_manager_never_issues(self):
        """These could be somebody's secret name, so they must not be taken for an ID"""
        for value in [
            "cdc0a8866ad64136bfd4b04f01149173",
            "{cdc0a886-6ad6-4136-bfd4-b04f01149173}",
            "urn:uuid:cdc0a886-6ad6-4136-bfd4-b04f01149173",
        ]:
            self.assertFalse(is_uuid(value), value)

    def test_names_and_non_strings(self):
        for value in ["smtp.password", "", " ", None, 42, ["a"]]:
            self.assertFalse(is_uuid(value), value)


class TestResolveSecretName(unittest.TestCase):
    def setUp(self):
        plugin.clear_caches()
        self.client = FakeClient()

    def resolve(self, name, project=None):
        return LookupModule.resolve_secret_name(self.client, SCOPE, ORG, name, project)

    def test_unique_name(self):
        self.assertEqual(self.resolve("smtp.password"), SECRETS[0]["id"])

    def test_unique_name_needs_no_project_listing(self):
        self.resolve("smtp.password")
        self.assertEqual(self.client.count("projects.list"), 0)

    def test_name_is_case_sensitive_and_suggests_the_near_miss(self):
        with self.assertRaises(AnsibleLookupError) as ctx:
            self.resolve("SMTP.Password")
        self.assertIn("Did you mean: 'smtp.password'", str(ctx.exception))

    def test_surrounding_whitespace_is_not_silently_ignored(self):
        with self.assertRaises(AnsibleLookupError) as ctx:
            self.resolve(" smtp.password ")
        self.assertIn("Did you mean", str(ctx.exception))

    def test_unknown_name(self):
        with self.assertRaises(AnsibleLookupError) as ctx:
            self.resolve("does.not.exist")
        self.assertIn("No secret named 'does.not.exist'", str(ctx.exception))
        self.assertNotIn("Did you mean", str(ctx.exception))

    def test_duplicate_name_is_an_error_naming_every_candidate(self):
        with self.assertRaises(AnsibleLookupError) as ctx:
            self.resolve("DB_PASSWORD")
        message = str(ctx.exception)
        self.assertIn("2 secrets are named 'DB_PASSWORD'", message)
        self.assertIn(SECRETS[1]["id"], message)
        self.assertIn(SECRETS[2]["id"], message)

    def test_duplicate_name_resolved_by_project_name(self):
        self.assertEqual(self.resolve("DB_PASSWORD", "staging"), SECRETS[2]["id"])

    def test_duplicate_name_resolved_by_project_id(self):
        self.assertEqual(self.resolve("DB_PASSWORD", PROD.upper()), SECRETS[1]["id"])
        self.assertEqual(self.client.count("projects.list"), 0)

    def test_name_exists_only_in_another_project(self):
        with self.assertRaises(AnsibleLookupError) as ctx:
            self.resolve("smtp.password", "staging")
        self.assertIn("exists in another project", str(ctx.exception))

    def test_unknown_project_lists_the_visible_ones(self):
        with self.assertRaises(AnsibleLookupError) as ctx:
            self.resolve("smtp.password", "nope")
        self.assertIn("production, staging", str(ctx.exception))

    def test_ambiguous_project_name(self):
        with self.assertRaises(AnsibleLookupError) as ctx:
            self.resolve("smtp.password", "twin")
        self.assertIn("More than one project is named 'twin'", str(ctx.exception))

    def test_secret_without_a_project(self):
        self.assertEqual(self.resolve("orphan"), SECRETS[3]["id"])
        self.assertEqual(self.resolve("no-projects-field"), SECRETS[4]["id"])
        with self.assertRaises(AnsibleLookupError):
            self.resolve("no-projects-field", "production")

    def test_no_secrets_visible(self):
        self.client = FakeClient(secrets_data=[])
        with self.assertRaises(AnsibleLookupError):
            self.resolve("smtp.password")

    def test_list_failure_names_the_organization(self):
        self.client = FakeClient(fail_list=True)
        with self.assertRaises(AnsibleLookupError) as ctx:
            self.resolve("smtp.password")
        self.assertIn(ORG, str(ctx.exception))

    def test_listing_is_cached_per_process(self):
        for _ in range(5):
            self.resolve("smtp.password")
            self.resolve("DB_PASSWORD", "staging")
        self.assertEqual(self.client.count("secrets.list"), 1)
        self.assertEqual(self.client.count("projects.list"), 1)

    def test_cache_is_not_shared_across_organizations_or_tokens(self):
        other_org = "20e8cbfa-7bd2-4361-bd6f-b02e013f9c42"
        self.resolve("smtp.password")
        LookupModule.resolve_secret_name(self.client, SCOPE, other_org, "smtp.password")
        LookupModule.resolve_secret_name(
            self.client, ("other-token",) + SCOPE[1:], ORG, "smtp.password"
        )
        self.assertEqual(self.client.count("secrets.list"), 3)


class OptionsHarness(LookupModule):
    """Options are normally registered by Ansible's plugin loader from DOCUMENTATION. Outside the
    loader there is nothing to register them, so this supplies the documented defaults instead.
    """

    DEFAULTS = {
        "base_url": plugin.BITWARDEN_BASE_URL,
        "api_url": plugin.BITWARDEN_API_URL,
        "identity_url": plugin.BITWARDEN_IDENTITY_URL,
        "state_file_dir": "~/.config/bitwarden-sm-ansible",
        "field": "value",
        "by": "auto",
    }

    def set_options(self, task_keys=None, var_options=None, direct=None):
        self._test_options = dict(self.DEFAULTS, **(direct or {}))

    def get_option(self, option, hostvars=None):
        return self._test_options.get(option)


class TestRun(unittest.TestCase):
    """run() end to end, with the client and the organization discovery replaced"""

    TOKEN = "0.4eaea7be-6a0b-4c0b-861e-b033001532a9.ydNqCpyZ8E7a171FjZn89WhKE1eEQF:2WQh70hSQQZFXm+QteNYsg=="

    def setUp(self):
        plugin.clear_caches()
        self.client = FakeClient()
        self.discoveries = 0
        self._get_client = LookupModule.get_client
        self._discover = plugin.organization_id_from_access_token
        LookupModule.get_client = staticmethod(lambda *args: self.client)

        def discover(access_token, identity_url):
            self.discoveries += 1
            return ORG

        plugin.organization_id_from_access_token = discover

    def tearDown(self):
        LookupModule.get_client = self._get_client
        plugin.organization_id_from_access_token = self._discover

    def run_lookup(self, *terms, **options):
        options.setdefault("access_token", self.TOKEN)
        return OptionsHarness().run(list(terms), variables={}, **options)

    def test_by_id_never_lists(self):
        self.assertEqual(self.run_lookup(SECRETS[0]["id"]), ["value-of-1"])
        self.assertEqual(self.client.count("secrets.list"), 0)
        self.assertEqual(self.discoveries, 0)

    def test_by_name(self):
        self.assertEqual(self.run_lookup("smtp.password"), ["value-of-1"])
        self.assertEqual(self.discoveries, 1)

    def test_by_name_with_field(self):
        self.assertEqual(self.run_lookup("smtp.password", field="note"), ["a note"])

    def test_explicit_organization_id_skips_discovery(self):
        self.assertEqual(
            self.run_lookup("smtp.password", organization_id=ORG), ["value-of-1"]
        )
        self.assertEqual(self.discoveries, 0)

    def test_invalid_organization_id(self):
        self.assertRaises(
            AnsibleError, self.run_lookup, "smtp.password", organization_id="acme"
        )

    def test_several_terms_mixing_names_and_ids_keep_their_order(self):
        result = self.run_lookup("orphan", SECRETS[0]["id"], "smtp.password")
        self.assertEqual(result, ["value-of-4", "value-of-1", "value-of-1"])
        self.assertEqual(self.client.count("secrets.list"), 1)
        self.assertEqual(self.discoveries, 1)

    def test_uuid_shaped_name_needs_by_key(self):
        name = SECRETS[5]["key"]
        # auto: a UUID is an ID, and no secret has this ID
        self.assertRaises(AnsibleLookupError, self.run_lookup, name)
        self.assertEqual(self.run_lookup(name, by="key"), ["value-of-6"])

    def test_by_id_rejects_a_name(self):
        self.assertRaises(AnsibleError, self.run_lookup, "smtp.password", by="id")
        self.assertEqual(self.client.calls, [])

    def test_invalid_by(self):
        self.assertRaises(AnsibleError, self.run_lookup, "smtp.password", by="name")

    def test_project_with_a_secret_id_is_rejected_before_any_request(self):
        self.assertRaises(
            AnsibleError, self.run_lookup, SECRETS[0]["id"], project="production"
        )
        self.assertEqual(self.client.calls, [])

    def test_empty_and_non_string_terms(self):
        for bad in ["", "   ", None, 42, ["smtp.password"]]:
            self.assertRaises(AnsibleError, self.run_lookup, bad)
        self.assertRaises(AnsibleError, self.run_lookup)

    def test_one_bad_term_fetches_nothing(self):
        self.assertRaises(
            AnsibleLookupError, self.run_lookup, "smtp.password", "does.not.exist"
        )

    def test_ambiguous_name_through_run(self):
        self.assertRaises(AnsibleLookupError, self.run_lookup, "DB_PASSWORD")
        self.assertEqual(
            self.run_lookup("DB_PASSWORD", project="production"), ["value-of-2"]
        )


class TestOrganizationDiscovery(unittest.TestCase):
    def setUp(self):
        self._urlopen = plugin.urlopen
        self.token = plugin.AccessToken(TestRun.TOKEN)

    def tearDown(self):
        plugin.urlopen = self._urlopen

    def fake_identity(self, body):
        import base64, json

        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return body

        self.requests = []

        def urlopen(request, timeout=None):
            self.requests.append(request)
            return Response()

        plugin.urlopen = urlopen

    @staticmethod
    def jwt(claims):
        import base64, json

        payload = (
            base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        )
        return ('{"access_token": "header.%s.signature"}' % payload).encode()

    def test_reads_the_organization_claim(self):
        self.fake_identity(self.jwt({"organization": ORG, "sub": "x"}))
        result = plugin.organization_id_from_access_token(
            self.token, "https://identity.example.com"
        )
        self.assertEqual(result, ORG)
        self.assertEqual(
            self.requests[0].full_url, "https://identity.example.com/connect/token"
        )

    def test_missing_claim(self):
        self.fake_identity(self.jwt({"sub": "x"}))
        self.assertRaises(
            AnsibleError,
            plugin.organization_id_from_access_token,
            self.token,
            "https://identity.example.com",
        )

    def test_garbage_response(self):
        self.fake_identity(b"<html>502</html>")
        self.assertRaises(
            AnsibleError,
            plugin.organization_id_from_access_token,
            self.token,
            "https://identity.example.com",
        )

    def test_network_failure_does_not_leak_credentials(self):
        def urlopen(request, timeout=None):
            raise plugin.URLError("refused: " + request.data.decode())

        plugin.urlopen = urlopen
        with self.assertRaises(AnsibleError) as ctx:
            plugin.organization_id_from_access_token(
                self.token, "https://identity.example.com"
            )
        self.assertNotIn(self.token.client_secret, str(ctx.exception))
        self.assertIn("BWS_ORGANIZATION_ID", str(ctx.exception))


class TestAccessTokenFile(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.dir = tempfile.TemporaryDirectory()
        self.path = self.dir.name + "/token"

    def tearDown(self):
        self.dir.cleanup()

    def write(self, content, mode=0o600):
        import os

        with open(self.path, "w") as f:
            f.write(content)
        os.chmod(self.path, mode)

    def test_reads_and_strips_the_token(self):
        self.write(TestRun.TOKEN + "\n")
        self.assertEqual(plugin.read_access_token_file(self.path), TestRun.TOKEN)

    def test_refuses_a_file_other_users_can_read(self):
        for mode in (0o644, 0o640, 0o604):
            self.write(TestRun.TOKEN, mode)
            with self.assertRaises(AnsibleError) as ctx:
                plugin.read_access_token_file(self.path)
            self.assertIn("chmod 600", str(ctx.exception))
            self.assertNotIn(TestRun.TOKEN, str(ctx.exception))

    def test_missing_file(self):
        self.assertRaises(AnsibleError, plugin.read_access_token_file, self.path)

    def test_empty_file(self):
        self.write("\n")
        self.assertRaises(AnsibleError, plugin.read_access_token_file, self.path)

    def test_run_uses_the_file_when_no_token_is_given(self):
        self.write(TestRun.TOKEN)
        plugin.clear_caches()
        client = FakeClient()
        original = LookupModule.get_client
        seen = []

        def get_client(access_token, *args):
            seen.append(access_token.str)
            return client

        LookupModule.get_client = staticmethod(get_client)
        try:
            result = OptionsHarness().run(
                [SECRETS[0]["id"]], variables={}, access_token_file=self.path
            )
        finally:
            LookupModule.get_client = original
        self.assertEqual(result, ["value-of-1"])
        self.assertEqual(seen, [TestRun.TOKEN])


if __name__ == "__main__":if __name__ == "__main__":
    unittest.main()
