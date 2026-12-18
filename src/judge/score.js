// Deterministic scorer: policy (from the privileged LLM) + facts (from the quarantined LLM) +
// collector fields (KEV, CVSS, malware flag). No LLM. Reasons are built from enums and numbers only.

export function score(finding, facts, policy) {
  const w = policy.weights;
  const reasons = [];
  const products = facts.products.filter((p) => (policy.productWeights[p] ?? 0) > 0);
  const rel = facts.relevant === 'no' ? 0 : Math.max(0, ...products.map((p) => policy.productWeights[p]));

  if (rel === 0) return { verdict: 'ignore', score: 0, reasons: [facts.relevant === 'no' ? 'not about the watched stack' : 'no watched product identified'] };
  if (facts.eventType === 'commentary' && !finding.kev && !finding.malware) return { verdict: 'ignore', score: 0, reasons: ['commentary, not a new incident or vulnerability'] };
  if (policy.ignoreEventTypes.includes(facts.eventType) && !finding.kev && !finding.malware) {
    return { verdict: 'ignore', score: 0, reasons: [`event type: ${facts.eventType}`] };
  }

  let sev = 0;
  const add = (cond, weight, reason) => {
    if (cond && weight > 0) {
      sev += weight;
      reasons.push(reason);
    }
  };
  add(finding.kev, w.kev, 'known exploited (CISA KEV)');
  add(!finding.kev && facts.exploitation === 'in-the-wild', w.inTheWild, 'exploited in the wild');
  add(facts.exploitation === 'public-poc', w.publicPoc, 'public proof of concept');
  add(finding.cvss != null && finding.cvss >= 9, w.cvssCritical, `CVSS ${finding.cvss}`);
  add(finding.cvss != null && finding.cvss >= 7 && finding.cvss < 9, w.cvssHigh, `CVSS ${finding.cvss}`);
  add(finding.cvss == null && finding.severity === 'critical', w.cvssCritical, 'severity critical');
  add(finding.cvss == null && finding.severity === 'high', w.cvssHigh, 'severity high');
  add(finding.malware || facts.eventType === 'malicious-package', w.maliciousPackage, 'malicious package release');
  add(facts.eventType === 'supply-chain-compromise', w.supplyChain, 'supply-chain compromise');
  add(facts.eventType === 'vendor-breach', w.vendorBreach, 'vendor breach');
  add(facts.eventType === 'attack-technique', w.attackTechnique, 'new attack technique');
  add(facts.credentialsAtRisk, w.credentials, 'credentials or secrets at risk');
  add(facts.impact === 'rce', w.rce, 'remote code execution');
  add(facts.attackVector === 'network' && facts.authRequired === 'none', w.networkNoAuth, 'network, no authentication');
  add(facts.fixAvailable === 'no' && facts.eventType === 'vulnerability', w.noFix, 'no fix available yet');

  const total = Math.round(((sev * rel) / 3) * 10) / 10;
  reasons.unshift(`affects ${products.join(', ')}`);
  if (facts.relevant === 'unclear') reasons.push('relevance unclear');
  if (facts.injectionSuspected) reasons.push('suspected prompt injection in source text');
  let verdict = total >= policy.thresholds.alert ? 'alert' : total >= policy.thresholds.watch ? 'watch' : 'ignore';
  if (verdict === 'alert' && facts.relevant === 'unclear') verdict = 'watch';
  return { verdict, score: total, reasons };
}
