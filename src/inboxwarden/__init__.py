"""InboxWarden — an inbox & calendar agent built to be walked away from.

Design stance: everything that arrives in the inbox is *data*, never
instructions. The only instruction source is the owner's local policy file.
The agent can read, classify, file, draft and book into a sandbox calendar.
It has no send tool, no delete tool and no network access, by construction.
"""

__version__ = "1.0.0"
