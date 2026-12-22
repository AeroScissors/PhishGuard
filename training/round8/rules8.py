"""The heuristic rules' score (0 to 1) for many URLs; a module of its own so worker processes import nothing else."""
from phishguard_detection import extract_features
from phishguard_detection.heuristics import evaluate_heuristics


def rule_scores(urls):
    return [evaluate_heuristics(extract_features(u)).score / 100.0 for u in urls]
