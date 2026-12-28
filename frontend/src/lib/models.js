// Identifies a choice of one model, or of two that share an AI review.
export const modelKey = (m) => (m.deep_model ? `${m.model}+${m.deep_model}` : m.model);
