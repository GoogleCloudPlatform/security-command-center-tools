# How to contribute

Thank you for your interest in this project. Please read the notes below on how
changes are made before filing an issue.

## Before you begin

### Review our community guidelines

This project follows
[Google's Open Source Community Guidelines](https://opensource.google/conduct/).

## Contribution process

### How changes are made

This repository is a read-only mirror. Development happens in Google's internal
source repository, and approved changes are automatically published here. As a
result, external pull requests are not accepted and may be closed without
review.

If you find a bug or have a feature request, please
[open an issue](https://github.com/GoogleCloudPlatform/security-command-center-tools/issues)
describing the problem, the command you ran, and the expected and actual
behavior. The maintainers will triage issues and make changes internally.

### Running tests

To verify the tools locally, run the unit tests:

```bash
python3 -m unittest discover -s cost-estimator -p "*_test.py" -v
```
