from setuptools import setup, find_packages

setup(
    name="sentineldlp",
    version="1.0.0",
    description="Intelligent Secure File Transfer Monitoring, Data Loss Prevention & Digital Forensics Platform",
    author="Blue Team / Cybersecurity Engineering",
    packages=find_packages(),
    python_requires=">=3.11",
    install_requires=[
        "watchdog>=4.0.0",
        "psutil>=5.9.0",
        "pandas>=2.1.0",
        "numpy>=1.26.0",
        "scikit-learn>=1.4.0",
        "PySide6>=6.6.0",
        "reportlab>=4.1.0",
        "pytest>=8.0.0"
    ],
    entry_points={
        "console_scripts": [
            "sentineldlp=main:main",
        ],
    },
    classifiers=[
        "Topic :: Security",
        "Programming Language :: Python :: 3",
        "Operating System :: POSIX :: Linux",
        "Operating System :: Microsoft :: Windows",
    ],
)
