# PAWS evaluation summary

## Overall detection quality (all scored variants, majority vote over repetitions)

| System | Runs | TP | FP | FN | Precision [95% CI] | Recall [95% CI] | F1 | FPR | Baseline FPs | Runtime median (IQR) s | Coverage | Stability |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| full | 180 | 52 | 0 | 0 | 1.000 [0.93, 1.00] | 1.000 [0.93, 1.00] | 1.000 | 0.000 | 0 | 0.66 (0.62-0.69) | 100% | 1.000 |
| single-persona | 180 | 42 | 0 | 10 | 1.000 [0.92, 1.00] | 0.808 [0.68, 0.89] | 0.894 | 0.000 | 0 | 0.57 (0.54-0.60) | 92% | 1.000 |
| no-state | 180 | 39 | 0 | 13 | 1.000 [0.91, 1.00] | 0.750 [0.62, 0.85] | 0.857 | 0.000 | 0 | 0.66 (0.62-0.69) | 100% | 1.000 |
| browser-only | 36 | 33 | 0 | 19 | 1.000 [0.90, 1.00] | 0.635 [0.50, 0.75] | 0.776 | 0.000 | 0 | 22.19 (21.76-22.80) | 100% | n/a |

## Recall per category (single + multi + revealed blind variants)

| System | PK Ceremony validation | CL Credential lifecycle | AZ API authorization | SE Session management | RC Account recovery |
|---|---|---|---|---|---|
| full | 17/17 (1.000) | 10/10 (1.000) | 9/9 (1.000) | 9/9 (1.000) | 7/7 (1.000) |
| single-persona | 16/17 (0.941) | 6/10 (0.600) | 4/9 (0.444) | 9/9 (1.000) | 7/7 (1.000) |
| no-state | 17/17 (1.000) | 4/10 (0.400) | 7/9 (0.778) | 7/9 (0.778) | 4/7 (0.571) |
| browser-only | 0/17 (0.000) | 8/10 (0.800) | 9/9 (1.000) | 9/9 (1.000) | 7/7 (1.000) |

## Paired comparisons (McNemar exact, single-weakness variants)

- **full vs single-persona (all 27)**: reference-only detections b = 5, other-only c = 0, p = 0.0625, odds ratio = inf
- **full vs single-persona (CL+AZ, H3)**: reference-only detections b = 4, other-only c = 0, p = 0.125, odds ratio = inf
- **full vs no-state (all 27)**: reference-only detections b = 7, other-only c = 0, p = 0.01562, odds ratio = inf
- **full vs no-state (CL+AZ, H3)**: reference-only detections b = 4, other-only c = 0, p = 0.125, odds ratio = inf
- **full vs browser-only (all 27)**: reference-only detections b = 11, other-only c = 0, p = 0.0009766, odds ratio = inf
- **full vs browser-only (CL+AZ, H3)**: reference-only detections b = 1, other-only c = 0, p = 1, odds ratio = inf

## Hypotheses

- **H2_precision_ge_0.90**: precision = 1.0, wilson_95 = (0.9312077638761376, 1.0), supported_point = True, supported_lower_bound = True
- **H3_persona_model_matters**: b = 4, c = 0, p_value = 0.125, odds_ratio = None, supported = False

## Detection matrix (single-weakness variants)

| Weakness | full | single-persona | no-state | browser-only |
|---|---|---|---|---|
| PK-01 | ✔ | ✔ | ✔ | · |
| PK-02 | ✔ | ✔ | ✔ | · |
| PK-03 | ✔ | ✔ | ✔ | · |
| PK-04 | ✔ | ✔ | ✔ | · |
| PK-05 | ✔ | ✔ | ✔ | · |
| PK-06 | ✔ | ✔ | ✔ | · |
| PK-07 | ✔ | ✔ | ✔ | · |
| PK-08 | ✔ | ✔ | ✔ | · |
| PK-09 | ✔ | ✔ | ✔ | · |
| PK-10 | ✔ | · | ✔ | · |
| CL-01 | ✔ | · | · | · |
| CL-02 | ✔ | · | ✔ | ✔ |
| CL-03 | ✔ | ✔ | ✔ | ✔ |
| CL-04 | ✔ | ✔ | · | ✔ |
| CL-05 | ✔ | ✔ | · | ✔ |
| AZ-01 | ✔ | · | ✔ | ✔ |
| AZ-02 | ✔ | · | ✔ | ✔ |
| AZ-03 | ✔ | ✔ | ✔ | ✔ |
| AZ-04 | ✔ | ✔ | · | ✔ |
| SE-01 | ✔ | ✔ | ✔ | ✔ |
| SE-02 | ✔ | ✔ | · | ✔ |
| SE-03 | ✔ | ✔ | ✔ | ✔ |
| SE-04 | ✔ | ✔ | ✔ | ✔ |
| RC-01 | ✔ | ✔ | ✔ | ✔ |
| RC-02 | ✔ | ✔ | · | ✔ |
| RC-03 | ✔ | ✔ | ✔ | ✔ |
| RC-04 | ✔ | ✔ | · | ✔ |

## Multi-weakness / blind variants: missed weaknesses

- full: BLIND-1: none, BLIND-2: none, BLIND-3: none, BLIND-4: none, BLIND-5: none, MULTI-1: none, MULTI-2: none, MULTI-3: none
- single-persona: BLIND-1: none, BLIND-2: none, BLIND-3: AZ-01, BLIND-4: none, BLIND-5: none, MULTI-1: none, MULTI-2: AZ-01, AZ-02, CL-01, CL-02, MULTI-3: none
- no-state: BLIND-1: none, BLIND-2: none, BLIND-3: CL-05, BLIND-4: none, BLIND-5: none, MULTI-1: CL-05, SE-02, MULTI-2: AZ-04, CL-01, MULTI-3: RC-02
- browser-only: BLIND-1: none, BLIND-2: PK-01, BLIND-3: none, BLIND-4: PK-07, PK-09, BLIND-5: PK-02, MULTI-1: none, MULTI-2: CL-01, MULTI-3: PK-01, PK-06, PK-09
