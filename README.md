# services

This repository is a mono-repo that contains independent backend services operated under a single infrastructure and policy set.

Each service is isolated at the directory level, while sharing common operational principles such as security posture, deployment strategy, and server ownership.

## Repository Structure

- The repository root (`services/`) is the single Git repository.
- Each subdirectory represents an independent service.
- Additional services may be added as new top-level directories.

## Mono-repo Policy

- One Git repository, one main branch.
- Services are separated by directory, not by repository.
- A single commit may affect one or multiple services if required.
- Shared scripts or infrastructure definitions may live at the repository root.

## Service Independence

Each service directory must be able to:

- Be developed independently
- Be deployed independently
- Define its own runtime configuration
- Avoid implicit coupling with other services

Cross-service communication must be explicit and documented.

## Deployment

Deployment strategies are service-specific.
The mono-repo structure does not imply synchronized releases.

CI/CD pipelines, if present, should:

- Detect changed service directories
- Trigger deployment only for affected services

## Ownership

This repository is operated and maintained by the repository owner.
It is designed for self-hosted environments and direct infrastructure control.

## Notes

This repository favors clarity, explicitness, and operational correctness over abstraction or convenience.
