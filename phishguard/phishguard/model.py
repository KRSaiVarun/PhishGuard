from pathlib import Path
import joblib, pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction import DictVectorizer
from .features import extract_features
MODEL=Path("models/phishing_model.joblib")
def train_model(csv):
    df=pd.read_csv(csv)
    if not {"url","label"}.issubset(df.columns): raise ValueError("CSV needs url,label columns")
    df=df.dropna(subset=["url","label"]); df["label"]=df["label"].astype(int)
    if df.label.nunique()!=2 or not set(df.label.unique()).issubset({0,1}): raise ValueError("Labels must include 0=legitimate and 1=phishing")
    X=[extract_features(str(u)) for u in df.url]; y=df.label.tolist()
    if len(y)<10: raise ValueError("Use at least 10 labelled rows; substantially more is recommended.")
    xt,xv,yt,yv=train_test_split(X,y,test_size=.25,random_state=42,stratify=y)
    pipe=Pipeline([("vectorizer",DictVectorizer(sparse=False)),("classifier",RandomForestClassifier(n_estimators=250,class_weight="balanced",random_state=42))])
    pipe.fit(xt,yt); pred=pipe.predict(xv)
    Path("models").mkdir(exist_ok=True); joblib.dump(pipe,MODEL)
    print(classification_report(yv,pred,target_names=["legitimate","phishing"],zero_division=0))
    print("Confusion matrix:\n",confusion_matrix(yv,pred)); print("Saved:",MODEL)
    print("Demo dataset scores are not real-world performance claims.")
def load_model():
    if not MODEL.exists():
        return None
    try:
        return joblib.load(MODEL)
    except (ImportError, AttributeError, TypeError, ValueError) as exc:
        raise RuntimeError(
            f"Unable to load {MODEL}; install the pinned dependencies and retrain with "
            "`python -m phishguard.cli train` if the model was created by another scikit-learn version."
        ) from exc
