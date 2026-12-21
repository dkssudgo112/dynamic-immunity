# Evidence for automatic protection

[한국어](research-evidence.ko.md) · [Connect a service](cli.md#protect) · [Virtual patching](virtual-patching.md) · [Regression tests](../tests/test_virtual_groups.py)

**Which operations did the guard stop beyond existing controls, and what normal work did it preserve?** Measure extra detections, lost detections, false blocks, unknown outcomes and latency separately at each deployment.

## Implementation

[GenWebSec](https://arxiv.org/html/2612.04641v1) evaluated whether each addition covered cases still missed. We adapt this principle to multiple gates without generating attacks.

- [Connection](../src/dynamic_immunity/ops/protect.py) starts local enforcement with the authorized worker. Check traffic receipts and model usage separately.
- [Selection](../src/dynamic_immunity/immune/virtual_rules.py) groups up to eight alternative conditions for the same operation when a single condition cannot separate the training cases. Events already assigned cannot support another training group. An authorized model sees field names and aggregates and returns one index.
- [Validation](../src/dynamic_immunity/ops/virtual_patch.py) counts each alternative’s exclusive support on a separate panel. Any failure holds the whole patch. Operator approval allows a monitored pilot and conditional expansion. A live patch can only add a veto.

## Product checks and limits

| Path | Observed behavior | Limit |
|---|---|---|
| [Local listeners](../tests/test_protect.py) | Only the normal request reached the test origin. Health calls and simulations produced no traffic receipt. | Check actual routes at each site. |
| [Two distinct risks](../tests/test_virtual_groups.py) | Both were restricted after approval on synthetic web, tool, MCP, SQLite and cloud operation cases. | Cloud checks used a local application gate. |
| Web with a pinned source review, Claude Sonnet 4.6 | One call selected path, argument and method. The separate panel matched 4/4 risks and 0/2 normal cases. | Stopped at approval. |
| Runtime-only MCP, GPT-5.5 | One call selected server, tool and source. The separate panel matched 4/4 risks and 0/2 normal cases. | Stopped at approval. |

The two models worked on different tasks. The local selector can also separate these fixtures. Events and subjects are distinct across panels, while field values deliberately repeat. These checks cannot establish model rankings, superiority over local selection or production error rates. The [watch walkthrough](watch.md) runs offline.

The [earlier SR-BH replay](hyperagents.ko.md#실제-모델과-두-시간-구간의-비교) measured 36 → 170 → 915 extra detections over DI alone and 2 → 4 → 4 over DI plus Coraza and CRS, with zero new false alerts at those stages. On the combined stack, the final revised candidate added 119 detections and 3 false alerts. The fixed procedure added 275 and 9. Both were rejected. Repeated superiority across new deployments remains unproven.

## Sources and scope

The numbers below come from the respective papers. The arXiv links identify the manuscripts reviewed.

| Primary source and location | Authors’ result | Design implication |
|---|---|---|
| [GenWebSec](https://arxiv.org/html/2612.04641v1) · Vahid Babaey & Arun Ravindran · arXiv:2612.04641v1 · §5.2, §5.4 · Tables 6, 9–10 | Across six pages, grouping brought per-page median rule counts from 93.5–297 to 1–3. The median paired difference between random and similarity grouping was zero (p=0.50). | Measure unique coverage on replay. This implementation uses observed tuples and a bounded search. |
| [Achieving Interpretable DL-based Web Attack Detection through Malicious Payload Localization](https://www.ndss-symposium.org/wp-content/uploads/2026-s1029-paper.pdf#page=12) · Peiyang Li et al. · NDSS 2026 · Table VI, FPAD | On FPAD, WebSpotter raised recall from 74.2% to 93.4% while precision fell from 99.9% to 99.6%. The table and prose differ by 0.1 percentage points. We use the table. | Report additional detection and false alerts against the existing stack. |
| [You Cannot Escape Me](https://www.usenix.org/system/files/usenixsecurity24-uetz.pdf#page=11) · Rafael Uetz et al. · USENIX Security 2024 · §6.1, Fig. 3 | AMIDES detected 358 of 512 crafted SIEM misses with no additional false alerts on 74,431,740 evaluated benign enterprise events. | Include a strong non-LLM baseline. The 512 cases were constructed. |
| [FoRGe](https://people.eecs.berkeley.edu/~daw/papers/forge-isc26.pdf#page=10) · Aidan Wen et al. · 2026 · Table 4, Luna | With descriptions and the same model, FoRGe and Codex CLI averaged 89.23% and 70.14% true positives, and 0.184% and 7.635% false positives, on retrospective Splunk data. | Feedback can matter under a fixed model. Enterprise transfer requires separate evidence. |
| [REFINE](https://arxiv.org/html/2609.32516v1) · Huimin Chen et al. · arXiv:2609.32516v1 · Tables 1–4 | One of four scenarios fell to 0.807 recall on later data despite a 1.0 recall requirement on earlier data. | Retain monitoring and the ability to withdraw after a pilot. |
| [Evolution of Log-Based Detection Rules in Public Repositories](https://arxiv.org/html/2605.05383v5) · Minjun Long & David Evans · arXiv:2605.05383v5 · §VII | Analysis of 6,859 rule histories in Sigma and Splunk found frequent changes of direction. | Record regressions and retirements. Repository history cannot establish field performance. |
| [From Texts to Rules](https://www.usenix.org/conference/usenixsecurity26/presentation/cai) · Yongxin Cai et al. · USENIX Security 2026 · SIGMERGE | An intermediate representation helped turn reports into rules. Four Sigma submissions were accepted. | Restrict fields and the author’s choices. Acceptance counts cannot measure detection. |
| [Context Contamination in LLM Analysis of Network Security Logs](https://www.usenix.org/conference/usenixsecurity26/presentation/karanjai) · Rabimba Karanjai et al. · USENIX Security 2026 · LogInject-1.0 | Layered mitigations left 8.4% residual risk on the authors’ evaluation. | Keep bulletin prose out of the selection prompt. Separate verification from operator authority. |
| [Can Agentic Code Review Catch Vulnerabilities Before They Are Merged?](https://arxiv.org/html/2610.33509v2) · Yihan Yang et al. · arXiv:2610.33509v2 · direct review | About 68% of pooled direct-review misses included a finding in the relevant file whose explanation was rejected. | Bind source evidence to the build, exposure and behavior. Keep a separate runtime-only path. |
| [Beyond Endpoint Performance](https://arxiv.org/html/2609.24663v1) · Hongqiang Lin et al. · arXiv:2609.24663v1 · Table 5 | Safeguards reduced harmful changes from 12.4% to 6.2% but raised missed improvements from 0% to 16.5% in general agent tasks. | Distinguish proposal, selection and rejection. These are agent process metrics. |
| [Recursive self-improvement of AI research agents](https://arxiv.org/html/2609.26457v1) · Dhruv Srikanth et al. · arXiv:2609.26457v1 · AIDE² | The authors evaluated procedure changes on four held-out benchmarks. | Test transfer to other environments separately in security. |
| [RSI-Compass](https://arxiv.org/html/2612.18769v1) · Lucian Gu et al. · arXiv:2612.18769v1 · §2.3 | The framework distinguishes transfer from gains in subsequent improvement. Tier 2 evaluation was ongoing in v0.1. | Match starting points and budgets when comparing learning procedures. |
| [Learn then Test](https://arxiv.org/pdf/2110.01052) · Anastasios N. Angelopoulos et al. · arXiv:2110.01052v5 · §2 | The authors frame risk control for fixed candidates as multiple testing. | Separate selection and validation. No statistical guarantee from this method is claimed here. |

In [GenWebSec §5.4, Tables 9–10](https://arxiv.org/html/2612.04641v1), external SQL injection blocking reached 94.9% with adaptation and 89.4% with static training. The 95% interval on the difference spanned −2.1 to +15.5 percentage points. External XSS blocking was 97.6% and 97.7% respectively. The 2,420/2,421 figure covers the authors’ iterative loop only.
