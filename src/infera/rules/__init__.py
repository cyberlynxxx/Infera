"""Security rule registry with all 85 built-in Infera rules and custom YAML loader."""

from infera.rules.agentic_ai import register_agentic_ai_rules
from infera.rules.attack_chains import register_attack_chain_rules
from infera.rules.aws_ai import register_aws_ai_rules
from infera.rules.azure_ai import register_azure_ai_rules
from infera.rules.cicd_ai import register_cicd_ai_rules
from infera.rules.dockerfile_ai import register_dockerfile_ai_rules
from infera.rules.finops_gpu import register_finops_gpu_rules
from infera.rules.gcp_ai import register_gcp_ai_rules
from infera.rules.iac_state_cfn import register_iac_state_cfn_rules
from infera.rules.iam_escalation import register_iam_escalation_rules
from infera.rules.k8s_llm import register_k8s_llm_rules
from infera.rules.mlops import register_mlops_rules
from infera.rules.python_ai import register_python_ai_rules
from infera.rules.registry import RuleRegistry
from infera.rules.vector_db import register_vector_db_rules


def build_default_registry() -> RuleRegistry:
    """Return a RuleRegistry populated with all 85 built-in deterministic rules."""
    registry = RuleRegistry()
    register_aws_ai_rules(registry)
    register_gcp_ai_rules(registry)
    register_azure_ai_rules(registry)
    register_k8s_llm_rules(registry)
    register_vector_db_rules(registry)
    register_mlops_rules(registry)
    register_cicd_ai_rules(registry)
    register_agentic_ai_rules(registry)
    register_iac_state_cfn_rules(registry)
    register_dockerfile_ai_rules(registry)
    register_python_ai_rules(registry)
    register_iam_escalation_rules(registry)
    register_finops_gpu_rules(registry)
    register_attack_chain_rules(registry)
    return registry


__all__ = ["RuleRegistry", "build_default_registry"]
