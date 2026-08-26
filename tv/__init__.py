"""TerraVerdict: an automated semantic oracle for LLM-assisted IaC security repair.

The core engine is pure Python 3.10 stdlib -- no third-party dependencies -- so
the artifact reproduces anywhere `python3` runs. Terraform and Checkov are only
required for the inherited L1-L5 stack, which ships in the Docker image.
"""
__version__ = "0.1.0"
