"""Leakage-free feature preprocessing for OT/ICS machine learning models."""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler

from monitoring.feature_extraction import MODEL_FEATURE_COLUMNS


class OTFeaturePreprocessor:
    """Selects numeric model features and scales them strictly using training statistics."""

    def __init__(self, feature_columns: list[str] | None = None):
        self.feature_columns = list(feature_columns or MODEL_FEATURE_COLUMNS)
        self.scaler = StandardScaler()
        self._is_fitted = False

    def _extract_matrix(self, df: pd.DataFrame) -> np.ndarray:
        frame = df.reindex(columns=self.feature_columns, fill_value=0.0)
        mat = frame.to_numpy(dtype=float)
        mat = np.nan_to_num(mat, nan=0.0, posinf=0.0, neginf=0.0)
        return mat

    def fit(self, df: pd.DataFrame) -> "OTFeaturePreprocessor":
        X = self._extract_matrix(df)
        self.scaler.fit(X)
        self._is_fitted = True
        return self

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        if not self._is_fitted:
            raise RuntimeError("OTFeaturePreprocessor must be fitted on training data before transform().")
        X = self._extract_matrix(df)
        return self.scaler.transform(X)

    def fit_transform(self, df: pd.DataFrame) -> np.ndarray:
        self.fit(df)
        return self.transform(df)

    def raw_matrix(self, df: pd.DataFrame) -> np.ndarray:
        return self._extract_matrix(df)

