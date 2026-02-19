from setuptools import setup, find_packages

setup(
    name="ocsfify",
    version="0.1.0",
    description="Normalize AWS CloudTrail log events into OCSF v1.1 format",
    packages=find_packages(),
    python_requires=">=3.9",
    install_requires=[
        "click>=8.0",
    ],
    entry_points={
        "console_scripts": [
            "ocsfify=ocsfify.cli:cli",
        ],
    },
)
