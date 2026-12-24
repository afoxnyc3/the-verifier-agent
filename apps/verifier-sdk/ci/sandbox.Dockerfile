# Image for running checks (ruff, mypy, pytest) on pull request code.
# The verifier starts it with no network, a read-only root, the checkout
# mounted read-only at /work, and no capabilities. It holds no secrets.
#
# Not yet built or run in CI. Pin the base image to a digest you have reviewed.
# If your tests need the project's dependencies, install them here from a lock
# file on the default branch, never from the pull request.
FROM python:3.12-slim

RUN pip install --no-cache-dir ruff==0.17.8 mypy==2.5.0 pytest==9.2.0

USER 65534:65534
WORKDIR /work
