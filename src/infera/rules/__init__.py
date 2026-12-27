"""Security rule registry with all 28 mandatory Infera rules."""

from infera.rules.attack_chains import register_attack_chain_rules
from infera.rules.aws_ai import register_aws_ai_rules
from infera.rules.azure_ai import register_azure_ai_rules
from infera.rules.gcp_ai import register_gcp_ai_rules
from infera.rules.k8s_llm import register_k8s_llm_rules
from infera.rules.registry import RuleRegistry
from infera.rules.vector_db import register_vector_db_rules


def build_default_registry() -> RuleRegistry:
    """Return a RuleRegistry populated with all 28 deterministic rules."""
    registry = RuleRegistry()
    register_aws_ai_rules(registry)
    register_gcp_ai_rules(registry)
    register_azure_ai_rules(registry)
    register_k8s_llm_rules(registry)
    register_vector_db_rules(registry)
    register_attack_chain_rules(registry)
    return registry


__all__ = ["RuleRegistry", "build_default_registry"]
