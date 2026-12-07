# Bitwarden Secrets Manager Collection

Securely retrieve secrets from Bitwarden Secrets Manager and use them in your Ansible playbooks.

## Getting started

### Install dependencies

The Bitwarden Secrets Manager Collection requires the `bitwarden-sdk` package. You can install it by
running the following command:

```bash
pip install bitwarden-sdk
```

### Install the collection

You can install the Bitwarden Secrets Manager Collection by running:

```bash
ansible-galaxy collection install bitwarden.secrets
```

### Update your playbook

Before running your playbook, you need to set the `BWS_ACCESS_TOKEN` environment variable:

```bash
# the line below will prevent lines with leading spaces from being saved to bash history
export HISTCONTROL=ignorespace

# the space in the line below keeps your access token out of bash history
 export BWS_ACCESS_TOKEN=<your_access_token>
```

Alternatively, you may supply the access token as a parameter to the `bitwarden.secrets.lookup`
plugin:

<!-- prettier-ignore -->
```yaml
- name: A simple example
  hosts: localhost

  vars_prompt:
  - name: "your_access_token"
    prompt: "Enter your Bitwarden access token"
    private: yes

  vars:
    some_secret: "{{ lookup('bitwarden.secrets.lookup', '<your_secret_id>', access_token=your_access_token) }}"
```

<!-- prettier-ignore -->
> [!Note]\
> We are using a `vars_prompt` to avoid storing the access token in the playbook. While
> there are many ways to pass the access token to the lookup plugin, we recommend against storing it
> in the playbook itself.

### Look a secret up by name

A secret can be addressed by its name (its "key" in Secrets Manager) instead of its ID:

<!-- prettier-ignore -->
```yaml
vars:
  db_password: "{{ lookup('bitwarden.secrets.lookup', 'database.production.password') }}"
```

A term that is a UUID is treated as a secret ID, anything else as a name. Names are matched exactly
and case-sensitively.

Secrets Manager does not require names to be unique, even inside one project. A name that matches
more than one secret fails with an error listing the candidates; the plugin never picks one for you.
Narrow the lookup with `project=` (a project name or ID), or use the secret ID:

<!-- prettier-ignore -->
```yaml
vars:
  db_password: "{{ lookup('bitwarden.secrets.lookup', 'DATABASE_PASSWORD', project='production') }}"
```

| Option            | Purpose                                                                                                                                     |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `by`              | `auto` (default), `id`, or `key`. Use `by='key'` for a secret whose name is itself a UUID.                                                  |
| `project`         | Only consider secrets in this project (name or ID). Not allowed together with a secret ID.                                                  |
| `organization_id` | Organization that owns the secrets, or `BWS_ORGANIZATION_ID`. Optional: when omitted it is read from the token issued for the access token. |

Looking a secret up by name lists the names and IDs the machine account can read (never values) and
then fetches the match. The listing is cached for the lifetime of the Ansible process, so a play that
reads many secrets by name lists them once.

### Configure it once in ansible.cfg

The access token can be read from a file, and the settings that are the same for every lookup can
live in `ansible.cfg`, so that playbooks need neither environment variables nor per-lookup options:

```ini
[bitwarden_secrets]
access_token_file = ~/.config/bitwarden/access-token
base_url = https://vault.bitwarden.eu
```

The token file must not be readable by other users (`chmod 600`). `BWS_ACCESS_TOKEN_FILE`,
`BWS_BASE_URL` and `BWS_ORGANIZATION_ID` are the equivalent environment variables.

For more information on how to use the Bitwarden Secrets Manager Collection, see the
[documentation](https://bitwarden.com/help/ansible-integration).

### Run your playbook

Once you've updated your playbook to use the Bitwarden Secrets Manager lookup plugin, you can run it
with the `ansible-playbook` command:

```bash
ansible-playbook <path_to_your_playbook.yml>
```

#### macOS

If your Ansible controller is running macOS, you may need to set the following environment variable
to avoid an error related to fork safety:

```bash
export OBJC_DISABLE_INITIALIZE_FORK_SAFETY=YES
```

See
[running on macos as a control node](https://docs.ansible.com/ansible/latest/reference_appendices/faq.html#running-on-macos-as-a-control-node)
and [this GitHub issue](https://github.com/ansible/ansible/issues/49207) for more details.
