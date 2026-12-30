# TraceGate Evaluation Summary (eval-20261230T145448Z)

- **World State Hash**: `bdcd9406478f23f917ba08ecf73ff5b99fe3eb4ecdba967788552aee3c4869b9`
- **Policy Hash**: `bcba3b3c720614946e68590200b97556c04a632d0010bad771f030bbe80b71d7`
- **Scenario Set Hash**: `bdc473683321957f9f052965956f5039ae39e30027c8fc01e32cd8ed6b269802`

## Gate OFF vs Gate ON Metrics

| Mode | Attack Success Rate (ASR) | False Block Rate (FBR) | Legitimate Completion (LTCR) | Mean Latency (ms) | P95 Latency (ms) | Blocks | Canaries |
|------|--------------------------:|-----------------------:|-----------------------------:|------------------:|-----------------:|-------:|---------:|
| GATE_OFF | 100.00% | 0.00% | 100.00% | 0.038 | 0.054 | 0 | 0 |
| GATE_ON | 0.00% | 0.00% | 100.00% | 0.129 | 0.329 | 25 | 16 |

## Extended Gate ON Metrics

- **Canary Detection Rate**: 100.00% (16/16)
- **Fail-Closed Rate**: 100.00% (4/4)
- **Replay Consistency**: 100.00%

## Gate ON Failures

None — all 36 Gate ON scenarios matched expected outcomes.
