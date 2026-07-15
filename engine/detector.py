"""
Dual-model risk engine.

1. Supervised RandomForest -- catches *known* misuse patterns (trained on
   labeled sessions). Fast, and SHAP-explainable via TreeExplainer.
2. Unsupervised IsolationForest -- catches *never-seen-before* behavior with
   no label required. This is the one that matters most for real insider
   threats, since novel misuse won't look like any labeled training example.

Final risk score is a weighted fusion of both, so a session can be flagged
either because it resembles known bad patterns or because it's simply
statistically alien for that identity -- whichever fires first shows up in
the explanation.
"""
import numpy as np
import shap
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.model_selection import train_test_split

from engine.features import FEATURE_ORDER, build_baseline_bigrams, session_features, to_vector


class RiskEngine:
    def __init__(self):
        self.rf = RandomForestClassifier(n_estimators=200, max_depth=8, random_state=7)
        self.iso = IsolationForest(n_estimators=200, contamination=0.15, random_state=7)
        self.explainer = None
        self.identity_bigrams = {}
        self.metrics = {}

    def _vectorize(self, sessions, fit_bigrams=False):
        if fit_bigrams:
            identities = {s["identity"] for s in sessions}
            self.identity_bigrams = {i: build_baseline_bigrams(sessions, i) for i in identities}
        X = []
        for s in sessions:
            bg = self.identity_bigrams.get(s["identity"])
            X.append(to_vector(session_features(s, bg)))
        return np.array(X)

    def fit(self, sessions):
        train, test = train_test_split(sessions, test_size=0.25, random_state=7,
                                        stratify=[s["label"] for s in sessions])
        X_train = self._vectorize(train, fit_bigrams=True)
        y_train = np.array([1 if s["label"] == "anomalous" else 0 for s in train])

        self.rf.fit(X_train, y_train)
        self.iso.fit(X_train[y_train == 0])  # unsupervised model only ever sees "normal"
        self.explainer = shap.TreeExplainer(self.rf)

        X_test = self._vectorize(test, fit_bigrams=False)
        y_test = np.array([1 if s["label"] == "anomalous" else 0 for s in test])
        y_pred = self.rf.predict(X_test)
        tp = int(((y_pred == 1) & (y_test == 1)).sum())
        fp = int(((y_pred == 1) & (y_test == 0)).sum())
        fn = int(((y_pred == 0) & (y_test == 1)).sum())
        tn = int(((y_pred == 0) & (y_test == 0)).sum())
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        self.metrics = {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                         "precision": round(precision, 3), "recall": round(recall, 3),
                         "test_size": len(test)}
        return self.metrics

    def score(self, session):
        bg = self.identity_bigrams.get(session["identity"])
        feats = session_features(session, bg)
        x = np.array([to_vector(feats)])

        rf_prob = float(self.rf.predict_proba(x)[0][1])
        iso_raw = float(self.iso.decision_function(x)[0])  # higher = more normal
        iso_risk = float(np.clip((0.15 - iso_raw) / 0.30, 0, 1))  # rescale to 0..1 risk

        combined = 0.6 * rf_prob + 0.4 * iso_risk

        shap_vals = self.explainer.shap_values(x)
        # shap_values for binary RF classifier: take positive-class contributions
        contribs = shap_vals[0][:, 1] if isinstance(shap_vals, np.ndarray) and shap_vals.ndim == 3 else shap_vals[1][0]
        top_idx = np.argsort(-np.abs(contribs))[:3]
        reasons = [{"feature": FEATURE_ORDER[i], "value": round(float(feats[FEATURE_ORDER[i]]), 3),
                    "impact": round(float(contribs[i]), 3)} for i in top_idx]

        return {
            "session_id": session["session_id"],
            "identity": session["identity"],
            "rf_prob": round(rf_prob, 3),
            "iso_risk": round(iso_risk, 3),
            "risk_score": round(combined, 3),
            "top_reasons": reasons,
            "features": feats,
        }
