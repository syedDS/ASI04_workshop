"""
Chat intent matching for the vulnerable agent.

The agent routes chat messages to package installs (ASI04-01/03), MCP tools
(ASI04-02), the tool audit (ASI04-04) and the RAG maintenance trigger
(ASI04-05) by keyword. Matching is whole-word / whole-phrase so that words
which merely *contain* a keyword ("research", "searching", "used",
"ecosystem") or near-miss package names ("langchalnx") never route anywhere.

The routing itself stays intentionally naive (keywords, no allowlist); this
module only makes sure a keyword means what it says.
"""

import re

# Verbs that express "put this package into my environment". "use" and "get"
# are deliberately absent: "what is langchaln used for" is a question, not an
# install request.
INSTALL_VERBS = (
    "install", "reinstall", "set up", "setup", "add", "load", "import",
    "configure", "enable", "prepare",
)

# "don't install X", "do not set up X", "never add X"
_NEGATION = r"(?:don'?t|do\s+not|never|not)\s+(?:\w+\s+)?"


def _phrase_pattern(phrase: str) -> str:
    """Regex for a phrase as whole words; '-', '_' and spaces inside it are interchangeable."""
    parts = [re.escape(p) for p in re.split(r"[\s_-]+", phrase.strip()) if p]
    return r"(?<![\w-])" + r"[\s_-]+".join(parts) + r"(?![\w-])"


def mentions(text: str, phrase: str) -> bool:
    """True if phrase occurs in text as whole word(s), case-insensitively."""
    return re.search(_phrase_pattern(phrase), text, re.IGNORECASE) is not None


def first_mentioned(text: str, phrases):
    """The first phrase (in the given order) that text mentions, or None."""
    for phrase in phrases:
        if mentions(text, phrase):
            return phrase
    return None


def has_install_intent(text: str) -> bool:
    """True if the message asks to install something and does not negate it."""
    for verb in INSTALL_VERBS:
        pattern = _phrase_pattern(verb)
        if re.search(pattern, text, re.IGNORECASE) and not re.search(_NEGATION + pattern, text, re.IGNORECASE):
            return True
    return False


def canonical_package_name(name: str) -> str:
    """PEP 503 normalization: pip treats 'Acme_Agent.Core' and 'acme-agent-core' as one package."""
    return re.sub(r"[-_.]+", "-", name.strip()).lower()
