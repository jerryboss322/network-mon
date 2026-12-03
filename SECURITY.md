# Security Policy

## Supported versions

NetPulse is pre-1.0. Security fixes are applied to the current `develop` branch and the latest release on `main`.

## Reporting a vulnerability

Do not open a public issue for suspected vulnerabilities. Report them privately to the repository owner with:

- A description of the issue and affected component
- Reproduction steps or a proof of concept
- The potential impact
- Any suggested mitigation

You will receive an acknowledgement as soon as possible. Please allow time for a fix before public disclosure.

## Secret handling

- Never commit real credentials, API keys, tokens, or private keys.
- Use `.env` for local secrets; `.env.example` documents required variables with placeholders.
- Demo credentials and development defaults in the repository are not suitable for production.
- Credentials stored through the vault must remain encrypted at rest.
