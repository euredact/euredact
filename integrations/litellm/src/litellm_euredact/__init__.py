"""euRedact guardrail for the LiteLLM proxy.

In ``config.yaml``::

    guardrails:
      - guardrail_name: euredact
        litellm_params:
          guardrail: litellm_euredact.EuredactGuardrail
          mode: [pre_call, post_call]
          default_on: true
"""

from litellm_euredact._version import __version__
from litellm_euredact.guardrail import EuredactGuardrail

__all__ = ["EuredactGuardrail", "__version__"]
