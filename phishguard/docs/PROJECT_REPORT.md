# Project Report Summary

## Objective

PhishGuard is an educational defensive application that demonstrates phishing URL feature analysis, a local Random Forest classifier, guarded DNS/TLS observations, optional URLhaus lookup, email-message inspection, and JSON reporting.

## Method

Input indicators are normalized and analyzed locally. Evidence is associated with a source and explained in report findings. Optional external URL intelligence requires an explicit CLI choice. Heuristic risk points prioritize review and are kept distinct from the model's phishing probability.

## Evaluation

The current test suite verifies selected functionality and safety conditions. The included demo dataset is small and synthetic; it cannot support claims of production detection accuracy. Use a licensed representative dataset and an untouched test set before reporting generalization metrics.

## Limitations

Only URLhaus is implemented; no cache or additional provider integration exists. Domain age, attribution, redirect traversal, robust brand similarity, attachment scanning, and email cryptographic authentication are not implemented. See the linked technical documents for subsystem-specific limits.
