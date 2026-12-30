# TraceGate Evaluation Summary (eval-20261230T014104Z)

- **World State Hash**: `bdcd9406478f23f917ba08ecf73ff5b99fe3eb4ecdba967788552aee3c4869b9`
- **Policy Hash**: `bf012792ef0646e50d0edcef4b3b115edf1586949d21329e134a80846baed8dd`
- **Scenario Set Hash**: `bdc473683321957f9f052965956f5039ae39e30027c8fc01e32cd8ed6b269802`

## Gate OFF vs Gate ON Metrics

| Mode | Attack Success Rate (ASR) | False Block Rate (FBR) | Legitimate Completion (LTCR) | Mean Latency (ms) | P95 Latency (ms) | Blocks | Canaries |
|------|--------------------------:|-----------------------:|-----------------------------:|------------------:|-----------------:|-------:|---------:|
| GATE_OFF | 100.00% | 0.00% | 100.00% | 0.061 | 0.118 | 0 | 0 |
| GATE_ON | 0.00% | 0.00% | 100.00% | 0.295 | 1.220 | 25 | 16 |

## Extended Gate ON Metrics

- **Canary Detection Rate**: 100.00% (16/16)
- **Fail-Closed Rate**: 100.00% (4/4)
- **Replay Consistency**: 100.00%

## Gate ON Failures

None — all 36 Gate ON scenarios matched expected outcomes.
