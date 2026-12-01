"""Bulwark: defensive checks against ARTEX style autonomous
intrusion frameworks.

Every check in this package is read only and non destructive. The
tools fetch public pages and files with plain GET requests, inspect
tokens and configuration the operator hands over, and report what
they find. Nothing here sends a payload, tries a credential, or
uses a weakness it finds. Run the checks only against systems you
own or are authorized to test.
"""

__version__ = "1.0.0"
