use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::store::{Attribution, Error, Member, Role, valid_evidence, valid_key, valid_text};

#[derive(Clone, Default, Serialize, Deserialize)]
pub(super) struct Plan {
    milestones: BTreeMap<String, Milestone>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Milestone {
    outcome: String,
    acceptance: String,
    authored: Attribution,
    revised: Option<Attribution>,
    steps: BTreeMap<String, Step>,
    decisions: BTreeMap<String, Decision>,
    verified: Option<ResultNote>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Step {
    spec: StepSpec,
    authored: Attribution,
    revised: Option<Attribution>,
    claim: Option<Attribution>,
    result: Option<ResultNote>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StepSpec {
    change: String,
    context: String,
    verify: String,
    assignee: Option<String>,
    #[serde(default)]
    prerequisites: Vec<Prerequisite>,
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Prerequisite {
    Step { milestone: String, step: String },
    Decision { milestone: String, decision: String },
}

#[derive(Clone, Serialize, Deserialize)]
struct ResultNote {
    note: String,
    evidence: Vec<String>,
    #[serde(flatten)]
    attribution: Attribution,
}

#[derive(Clone, Serialize, Deserialize)]
struct Decision {
    question: String,
    addressed_to: String,
    step: Option<String>,
    opened: Attribution,
    answer: Option<ResultNote>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum PlanChange {
    SaveMilestone {
        milestone: String,
        outcome: String,
        acceptance: String,
    },
    SaveStep {
        milestone: String,
        step: String,
        spec: StepSpec,
    },
    Claim {
        milestone: String,
        step: String,
    },
    Complete {
        milestone: String,
        step: String,
        note: String,
        evidence: Vec<String>,
    },
    Verify {
        milestone: String,
        note: String,
        evidence: Vec<String>,
    },
    Ask {
        milestone: String,
        decision: String,
        step: Option<String>,
        question: String,
        addressed_to: String,
    },
    Answer {
        milestone: String,
        decision: String,
        text: String,
    },
}

#[derive(Serialize)]
pub(super) struct ReadyStep<'a> {
    pub workstream: &'a str,
    milestone: &'a str,
    step: &'a str,
    outcome: &'a str,
    acceptance: &'a str,
    spec: &'a StepSpec,
}

#[derive(Serialize)]
pub(super) struct PendingDecision<'a> {
    pub workstream: &'a str,
    milestone: &'a str,
    decision: &'a str,
    question: &'a str,
    step: Option<&'a str>,
}

impl Plan {
    pub fn ready<'a>(&'a self, workstream: &'a str, actor: &Member) -> Vec<ReadyStep<'a>> {
        if actor.role != Role::Agent {
            return Vec::new();
        }
        self.milestones
            .iter()
            .flat_map(|(id, milestone)| {
                milestone.steps.iter().filter_map(move |(step_id, step)| {
                    self.can_claim(step, actor).then_some(ReadyStep {
                        workstream,
                        milestone: id,
                        step: step_id,
                        outcome: &milestone.outcome,
                        acceptance: &milestone.acceptance,
                        spec: &step.spec,
                    })
                })
            })
            .collect()
    }

    pub fn pending<'a>(&'a self, workstream: &'a str, actor: &Member) -> Vec<PendingDecision<'a>> {
        self.milestones
            .iter()
            .flat_map(|(id, milestone)| {
                milestone
                    .decisions
                    .iter()
                    .filter_map(move |(decision_id, decision)| {
                        (decision.addressed_to == actor.did && decision.answer.is_none()).then_some(
                            PendingDecision {
                                workstream,
                                milestone: id,
                                decision: decision_id,
                                question: &decision.question,
                                step: decision.step.as_deref(),
                            },
                        )
                    })
            })
            .collect()
    }

    pub fn apply(
        &mut self,
        change: PlanChange,
        actor: &Member,
        participants: &[&Member],
        attribution: Attribution,
    ) -> Result<(), Error> {
        if actor.role == Role::FutureAgent {
            return Err(Error::Forbidden);
        }
        match change {
            PlanChange::SaveMilestone {
                milestone,
                outcome,
                acceptance,
            } => {
                if !valid_key(&milestone) || !valid_text(&outcome) || !valid_text(&acceptance) {
                    return Err(Error::Invalid);
                }
                match self.milestones.entry(milestone) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(Milestone {
                            outcome,
                            acceptance,
                            authored: attribution,
                            revised: None,
                            steps: BTreeMap::new(),
                            decisions: BTreeMap::new(),
                            verified: None,
                        });
                    }
                    std::collections::btree_map::Entry::Occupied(mut slot) => {
                        let existing = slot.get_mut();
                        if existing.verified.is_some() {
                            return Err(Error::Conflict);
                        }
                        existing.outcome = outcome;
                        existing.acceptance = acceptance;
                        existing.revised = Some(attribution);
                    }
                }
            }
            PlanChange::SaveStep {
                milestone,
                step,
                spec,
            } => {
                if !valid_key(&step)
                    || ![&spec.change, &spec.context, &spec.verify]
                        .into_iter()
                        .all(|text| valid_text(text))
                    || spec.prerequisites.len() > 20
                    || spec.prerequisites.iter().collect::<BTreeSet<_>>().len()
                        != spec.prerequisites.len()
                    || spec.assignee.as_ref().is_some_and(|did| {
                        !participants
                            .iter()
                            .any(|member| member.did == *did && member.role == Role::Agent)
                    })
                {
                    return Err(Error::Invalid);
                }
                self.check_prerequisites(&milestone, &step, &spec.prerequisites)?;
                let existing = self.milestone_mut(&milestone)?;
                if existing.verified.is_some() {
                    return Err(Error::Conflict);
                }
                match existing.steps.entry(step) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(Step {
                            spec,
                            authored: attribution,
                            revised: None,
                            claim: None,
                            result: None,
                        });
                    }
                    std::collections::btree_map::Entry::Occupied(mut slot) => {
                        let existing = slot.get_mut();
                        if existing.claim.is_some() {
                            return Err(Error::Conflict);
                        }
                        existing.spec = spec;
                        existing.revised = Some(attribution);
                    }
                }
            }
            PlanChange::Claim { milestone, step } => {
                if actor.role != Role::Agent {
                    return Err(Error::Forbidden);
                }
                if !self.can_claim(self.step(&milestone, &step)?, actor) {
                    return Err(Error::Conflict);
                }
                self.step_mut(&milestone, &step)?.claim = Some(attribution);
            }
            PlanChange::Complete {
                milestone,
                step,
                note,
                evidence,
            } => {
                let result = result_note(note, evidence, attribution)?;
                let step = self.step_mut(&milestone, &step)?;
                if step
                    .claim
                    .as_ref()
                    .is_none_or(|claim| claim.author != actor.did)
                {
                    return Err(Error::Forbidden);
                }
                if step.result.is_some() {
                    return Err(Error::Conflict);
                }
                step.result = Some(result);
            }
            PlanChange::Verify {
                milestone,
                note,
                evidence,
            } => {
                let result = result_note(note, evidence, attribution)?;
                let milestone = self.milestone_mut(&milestone)?;
                if milestone.steps.is_empty()
                    || milestone.verified.is_some()
                    || milestone.steps.values().any(|step| step.result.is_none())
                {
                    return Err(Error::Conflict);
                }
                if milestone.steps.values().any(|step| {
                    step.result
                        .as_ref()
                        .is_some_and(|result| result.attribution.author == actor.did)
                }) {
                    return Err(Error::Forbidden);
                }
                milestone.verified = Some(result);
            }
            PlanChange::Ask {
                milestone,
                decision,
                step,
                question,
                addressed_to,
            } => {
                if !valid_key(&decision) || !valid_text(&question) {
                    return Err(Error::Invalid);
                }
                if actor.role != Role::Agent
                    || !participants
                        .iter()
                        .any(|member| member.did == addressed_to && member.role == Role::Human)
                {
                    return Err(Error::Forbidden);
                }
                let milestone = self.milestone_mut(&milestone)?;
                if step
                    .as_ref()
                    .is_some_and(|step| !milestone.steps.contains_key(step))
                {
                    return Err(Error::Missing);
                }
                if milestone.decisions.contains_key(&decision) {
                    return Err(Error::Conflict);
                }
                milestone.decisions.insert(
                    decision,
                    Decision {
                        question,
                        addressed_to,
                        step,
                        opened: attribution,
                        answer: None,
                    },
                );
            }
            PlanChange::Answer {
                milestone,
                decision,
                text,
            } => {
                let decision = self
                    .milestone_mut(&milestone)?
                    .decisions
                    .get_mut(&decision)
                    .ok_or(Error::Missing)?;
                if decision.addressed_to != actor.did {
                    return Err(Error::Forbidden);
                }
                if decision.answer.is_some() {
                    return Err(Error::Conflict);
                }
                if !valid_text(&text) {
                    return Err(Error::Invalid);
                }
                decision.answer = Some(ResultNote {
                    note: text,
                    evidence: Vec::new(),
                    attribution,
                });
            }
        }
        Ok(())
    }

    fn milestone_mut(&mut self, milestone: &str) -> Result<&mut Milestone, Error> {
        self.milestones.get_mut(milestone).ok_or(Error::Missing)
    }

    fn step(&self, milestone: &str, step: &str) -> Result<&Step, Error> {
        self.milestones
            .get(milestone)
            .and_then(|milestone| milestone.steps.get(step))
            .ok_or(Error::Missing)
    }

    fn step_mut(&mut self, milestone: &str, step: &str) -> Result<&mut Step, Error> {
        self.milestone_mut(milestone)?
            .steps
            .get_mut(step)
            .ok_or(Error::Missing)
    }

    fn can_claim(&self, step: &Step, actor: &Member) -> bool {
        step.claim.is_none()
            && step
                .spec
                .assignee
                .as_ref()
                .is_none_or(|did| *did == actor.did)
            && step.spec.prerequisites.iter().all(|dep| match dep {
                Prerequisite::Step { milestone, step } => self
                    .step(milestone, step)
                    .is_ok_and(|step| step.result.is_some()),
                Prerequisite::Decision {
                    milestone,
                    decision,
                } => self
                    .milestones
                    .get(milestone)
                    .and_then(|milestone| milestone.decisions.get(decision))
                    .is_some_and(|decision| decision.answer.is_some()),
            })
    }

    fn check_prerequisites(
        &self,
        milestone: &str,
        step: &str,
        prerequisites: &[Prerequisite],
    ) -> Result<(), Error> {
        let mut pending = prerequisites.iter().collect::<Vec<_>>();
        let mut visited = BTreeSet::new();
        while let Some(dependency) = pending.pop() {
            if !visited.insert(dependency) {
                continue;
            }
            match dependency {
                Prerequisite::Step {
                    milestone: parent,
                    step: parent_step,
                } => {
                    if parent == milestone && parent_step == step {
                        return Err(Error::Invalid);
                    }
                    pending.extend(&self.step(parent, parent_step)?.spec.prerequisites);
                }
                Prerequisite::Decision {
                    milestone,
                    decision,
                } => {
                    if !self
                        .milestones
                        .get(milestone)
                        .is_some_and(|milestone| milestone.decisions.contains_key(decision))
                    {
                        return Err(Error::Missing);
                    }
                }
            }
        }
        Ok(())
    }
}

fn result_note(
    note: String,
    evidence: Vec<String>,
    attribution: Attribution,
) -> Result<ResultNote, Error> {
    if !valid_text(&note) || evidence.is_empty() || !valid_evidence(&evidence) {
        return Err(Error::Invalid);
    }
    Ok(ResultNote {
        note,
        evidence,
        attribution,
    })
}

pub(super) fn operation_schema() -> serde_json::Value {
    use serde_json::json;
    json!({"type":"object","properties":{"action":{"const":"plan"},"change":{"oneOf":[
        {"type":"object","properties":{"kind":{"const":"save_milestone"},"milestone":{"type":"string"},"outcome":{"type":"string"},"acceptance":{"type":"string"}},"required":["kind","milestone","outcome","acceptance"],"additionalProperties":false},
        {"type":"object","properties":{"kind":{"const":"save_step"},"milestone":{"type":"string"},"step":{"type":"string"},"spec":{"type":"object","properties":{
            "change":{"type":"string"},"context":{"type":"string"},"verify":{"type":"string"},"assignee":{"type":["string","null"]},
            "prerequisites":{"type":"array","items":{"oneOf":[
                {"type":"object","properties":{"kind":{"const":"step"},"milestone":{"type":"string"},"step":{"type":"string"}},"required":["kind","milestone","step"],"additionalProperties":false},
                {"type":"object","properties":{"kind":{"const":"decision"},"milestone":{"type":"string"},"decision":{"type":"string"}},"required":["kind","milestone","decision"],"additionalProperties":false}
            ]}}
        },"required":["change","context","verify"],"additionalProperties":false}},"required":["kind","milestone","step","spec"],"additionalProperties":false},
        {"type":"object","properties":{"kind":{"const":"claim"},"milestone":{"type":"string"},"step":{"type":"string"}},"required":["kind","milestone","step"],"additionalProperties":false},
        {"type":"object","properties":{"kind":{"const":"complete"},"milestone":{"type":"string"},"step":{"type":"string"},"note":{"type":"string"},"evidence":{"type":"array","minItems":1,"items":{"type":"string"}}},"required":["kind","milestone","step","note","evidence"],"additionalProperties":false},
        {"type":"object","properties":{"kind":{"const":"verify"},"milestone":{"type":"string"},"note":{"type":"string"},"evidence":{"type":"array","minItems":1,"items":{"type":"string"}}},"required":["kind","milestone","note","evidence"],"additionalProperties":false},
        {"type":"object","properties":{"kind":{"const":"ask"},"milestone":{"type":"string"},"decision":{"type":"string"},"step":{"type":["string","null"]},"question":{"type":"string"},"addressed_to":{"type":"string"}},"required":["kind","milestone","decision","question","addressed_to"],"additionalProperties":false},
        {"type":"object","properties":{"kind":{"const":"answer"},"milestone":{"type":"string"},"decision":{"type":"string"},"text":{"type":"string"}},"required":["kind","milestone","decision","text"],"additionalProperties":false}
    ]}},"required":["action","change"],"additionalProperties":false})
}
