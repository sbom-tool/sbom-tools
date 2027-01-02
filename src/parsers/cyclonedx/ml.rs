//! Models and datasets (`CycloneDX` 1.5+): the model form of the model-card and
//! data-governance entries that `convert_component` assembles.

use super::wire::{
    CdxDatasetChoice, CdxEnergyConsumption, CdxEnergyMeasure, CdxEthicalConsideration,
    CdxFairnessAssessment, CdxGovParty, CdxPerformanceMetric,
};

impl CdxDatasetChoice {
    pub(super) fn to_model(&self) -> crate::model::DatasetRef {
        match self {
            Self::Reference { reference } => crate::model::DatasetRef {
                reference: Some(reference.clone()),
                name: None,
                purl: None,
            },
            Self::Inline(inline) => crate::model::DatasetRef {
                reference: None,
                name: inline.name.clone(),
                purl: inline.purl.clone(),
            },
        }
    }
}

impl CdxFairnessAssessment {
    pub(super) fn to_model(&self) -> crate::model::FairnessAssessment {
        match self {
            Self::Text(text) => crate::model::FairnessAssessment {
                group_at_risk: Some(text.clone()),
                ..Default::default()
            },
            Self::Structured(obj) => crate::model::FairnessAssessment {
                group_at_risk: obj.group_at_risk.clone(),
                benefits: obj.benefits.clone(),
                harms: obj.harms.clone(),
                mitigation_strategy: obj.mitigation_strategy.clone(),
            },
        }
    }
}

impl CdxEthicalConsideration {
    pub(super) fn to_model(&self) -> crate::model::EthicalConsideration {
        match self {
            Self::Text(text) => crate::model::EthicalConsideration {
                name: Some(text.clone()),
                mitigation_strategy: None,
            },
            Self::Structured(obj) => crate::model::EthicalConsideration {
                name: obj.name.clone(),
                mitigation_strategy: obj.mitigation_strategy.clone(),
            },
        }
    }
}

impl CdxPerformanceMetric {
    pub(super) fn to_model(&self) -> crate::model::MetricEntry {
        crate::model::MetricEntry {
            metric_type: self.metric_type.clone(),
            value: self.value.clone(),
            slice: self.slice.clone(),
        }
    }
}

impl CdxEnergyConsumption {
    /// Training energy in kWh: prefer the spec `activityEnergyCost` (unit-normalized),
    /// otherwise the non-spec flat value.
    pub(super) fn training_energy_kwh(&self) -> Option<f64> {
        self.activity_energy_cost
            .as_ref()
            .and_then(CdxEnergyMeasure::as_kwh)
            .or_else(|| self.energy_kwh.filter(|v| v.is_finite() && *v >= 0.0))
    }
}

impl CdxEnergyMeasure {
    /// Normalize the measure to kWh based on its unit (defaults to kWh when unspecified).
    /// Returns `None` for unrecognized units or non-finite/negative values rather than
    /// silently mis-scaling by 10³–10⁶×.
    fn as_kwh(&self) -> Option<f64> {
        if !self.value.is_finite() || self.value < 0.0 {
            return None;
        }
        let unit = self.unit.as_deref().map(str::trim);
        match unit.map(str::to_ascii_lowercase).as_deref() {
            None | Some("kwh" | "") => Some(self.value),
            Some("wh") => Some(self.value / 1_000.0),
            Some("mwh") => Some(self.value * 1_000.0),
            Some("gwh") => Some(self.value * 1_000_000.0),
            Some("j") => Some(self.value / 3_600_000.0),
            Some("kj") => Some(self.value / 3_600.0),
            Some("mj") => Some(self.value / 3.6),
            Some("gj") => Some(self.value / 0.0036),
            Some(_) => None,
        }
    }
}

impl CdxGovParty {
    /// A human-readable display name for a governance party.
    pub(super) fn display_name(&self) -> Option<String> {
        match self {
            Self::Text(text) => Some(text.clone()),
            Self::Structured(party) => party
                .organization
                .as_ref()
                .and_then(|org| org.name.clone())
                .or_else(|| {
                    party
                        .contact
                        .as_ref()
                        .and_then(|contact| contact.name.clone().or_else(|| contact.email.clone()))
                }),
        }
    }
}
