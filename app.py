import os
from io import BytesIO

import joblib
import pandas as pd
import pytesseract
from flask import Flask, render_template, request, jsonify
from werkzeug.utils import secure_filename
from pypdf import PdfReader
from docx import Document
from PIL import Image, ImageOps, ImageEnhance

from url_features import extract_url_features


# --------------------------------------------------
# FLASK CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

EMAIL_MODEL_PATH = os.path.join(BASE_DIR, "email_model.pkl")
URL_MODEL_PATH = os.path.join(BASE_DIR, "url_model.pkl")

MAX_UPLOAD_SIZE = 10 * 1024 * 1024
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_SIZE

ALLOWED_EXTENSIONS = {"pdf", "docx", "png", "jpg", "jpeg", "webp"}

# Update this path if Tesseract is installed elsewhere.
TESSERACT_PATH = r"C:\Program Files\Tesseract-OCR\tesseract.exe"

if os.path.isfile(TESSERACT_PATH):
    pytesseract.pytesseract.tesseract_cmd = TESSERACT_PATH
else:
    print(
        "WARNING: Tesseract OCR was not found at the configured path. "
        "Screenshot analysis will fail until TESSERACT_PATH is corrected."
    )


# --------------------------------------------------
# LOAD MODELS
# --------------------------------------------------

if not os.path.isfile(EMAIL_MODEL_PATH):
    raise FileNotFoundError(
        f"Email model not found: {EMAIL_MODEL_PATH}. "
        "Place email_model.pkl beside app.py."
    )

if not os.path.isfile(URL_MODEL_PATH):
    raise FileNotFoundError(
        f"URL model not found: {URL_MODEL_PATH}. "
        "Place url_model.pkl beside app.py."
    )

email_model = joblib.load(EMAIL_MODEL_PATH)
url_artifact = joblib.load(URL_MODEL_PATH)

# Support either a dictionary artifact or a directly saved URL model.
if isinstance(url_artifact, dict):
    url_model = url_artifact.get("model")
    url_feature_columns = url_artifact.get("feature_columns")

    if url_model is None or not url_feature_columns:
        raise ValueError(
            "url_model.pkl must contain 'model' and 'feature_columns'."
        )
else:
    url_model = url_artifact
    url_feature_columns = None

print("Email model loaded successfully.")
print("URL model loaded successfully.")


# --------------------------------------------------
# COMMON HELPERS
# --------------------------------------------------

def allowed_file(filename):
    return (
        bool(filename)
        and "." in filename
        and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def get_phishing_class(classes):
    """Find the phishing label for common numeric and text label formats."""

    for label in classes:
        normalized = str(label).strip().lower()

        if normalized in {
            "1",
            "phishing",
            "phishing email",
            "phishing url",
            "malicious",
            "unsafe",
            "spam",
        }:
            return label

    # The email model is expected to use 1 for phishing.
    # Verify this mapping against the labels used during training.
    return None


def predict_phishing(model, text):
    """Predict phishing using the existing email model."""

    prediction = model.predict([text])[0]
    classes = list(getattr(model, "classes_", []))

    if not hasattr(model, "predict_proba"):
        raise RuntimeError(
            "The loaded email model does not support predict_proba()."
        )

    probabilities = model.predict_proba([text])[0]
    phishing_label = get_phishing_class(classes)

    if phishing_label is None:
        raise RuntimeError(
            "Could not identify the phishing class in the email model. "
            f"Model classes are: {classes}. Check the label mapping "
            "used when training email_model.pkl."
        )

    phishing_index = classes.index(phishing_label)
    phishing_probability = float(probabilities[phishing_index]) * 100

    is_phishing = (
        str(prediction).strip().lower()
        == str(phishing_label).strip().lower()
    )

    if is_phishing:
        result = "Phishing Email"
        risk_level = (
            "High" if phishing_probability >= 80 else "Medium"
        )
        result_class = "danger"

        recommendation = (
            "Do not click links or open attachments. Verify the sender "
            "through an independent, trusted channel."
        )

    else:
        result = "Likely Safe Email"

        risk_level = (
            "High" if phishing_probability >= 70
            else "Medium" if phishing_probability >= 30
            else "Low"
        )

        result_class = "safe"

        recommendation = (
            "The model classified this message as likely safe. This is "
            "not a guarantee; verify unexpected requests, links, and attachments."
        )

    return {
        "result": result,
        "result_class": result_class,
        "risk_level": risk_level,
        "prediction_probability": round(phishing_probability, 2),
        "probability_label": "Phishing probability",
        "recommendation": recommendation,
    }


# --------------------------------------------------
# FILE TEXT EXTRACTION
# --------------------------------------------------

def extract_pdf_text(file_bytes):
    """Extract selectable text from a PDF."""

    try:
        pdf = PdfReader(BytesIO(file_bytes), strict=False)

        if len(pdf.pages) > 100:
            raise ValueError(
                "PDF contains too many pages. Maximum: 100."
            )

        pages_text = []

        for page in pdf.pages:
            page_text = page.extract_text() or ""

            if page_text.strip():
                pages_text.append(page_text)

        extracted = "\n".join(pages_text).strip()

        if not extracted:
            raise ValueError(
                "No selectable text was found in this PDF. It may be "
                "a scanned PDF. Upload a screenshot/image or add PDF OCR support."
            )

        return extracted

    except ValueError:
        raise

    except Exception as exc:
        raise ValueError(
            f"Could not read this PDF: {exc}"
        ) from exc


def extract_docx_text(file_bytes):
    """Extract text from DOCX paragraphs and tables."""

    try:
        document = Document(BytesIO(file_bytes))

        parts = [
            paragraph.text.strip()
            for paragraph in document.paragraphs
            if paragraph.text and paragraph.text.strip()
        ]

        for table in document.tables:
            for row in table.rows:
                for cell in row.cells:
                    cell_text = cell.text.strip()

                    if cell_text:
                        parts.append(cell_text)

        extracted = "\n".join(parts).strip()

        if not extracted:
            raise ValueError(
                "No readable text was found in this Word document."
            )

        return extracted

    except ValueError:
        raise

    except Exception as exc:
        raise ValueError(
            "Could not read this Word file. Make sure it is a valid "
            f".docx file. Details: {exc}"
        ) from exc


def extract_image_text(file_bytes):
    """Extract text from a screenshot using Tesseract OCR."""

    if not os.path.isfile(TESSERACT_PATH):
        raise RuntimeError(
            "Tesseract OCR is not configured. Install Tesseract OCR "
            "and set TESSERACT_PATH to the actual tesseract.exe location."
        )

    try:
        with Image.open(BytesIO(file_bytes)) as original:
            image = ImageOps.exif_transpose(original)

            if image.width * image.height > 20_000_000:
                raise ValueError(
                    "Image is too large. Maximum: 20 megapixels."
                )

            image = image.convert("RGB")
            image = ImageOps.grayscale(image)
            image = ImageEnhance.Contrast(image).enhance(1.5)

            extracted = pytesseract.image_to_string(
                image,
                config="--psm 6"
            ).strip()

        if not extracted:
            raise ValueError(
                "OCR could not read text from this screenshot. "
                "Try a clearer, higher-resolution image."
            )

        return extracted

    except ValueError:
        raise

    except Exception as exc:
        raise ValueError(
            f"Could not process this image: {exc}"
        ) from exc


def extract_uploaded_text(upload):
    """Validate an upload and extract its text."""

    if upload is None or not upload.filename:
        raise ValueError(
            "Please select a PDF, DOCX, or screenshot first."
        )

    filename = secure_filename(upload.filename)

    if not filename or not allowed_file(filename):
        raise ValueError(
            "Unsupported file type. Use PDF, DOCX, PNG, JPG, JPEG, or WEBP."
        )

    file_bytes = upload.read()

    if not file_bytes:
        raise ValueError("The selected file is empty.")

    if len(file_bytes) > MAX_UPLOAD_SIZE:
        raise ValueError(
            "File is too large. Maximum upload size is 10 MB."
        )

    extension = filename.rsplit(".", 1)[1].lower()

    print(
        f"Received upload: {filename} ({len(file_bytes)} bytes)"
    )

    if extension == "pdf":
        text = extract_pdf_text(file_bytes)

    elif extension == "docx":
        text = extract_docx_text(file_bytes)

    else:
        text = extract_image_text(file_bytes)

    if not text.strip():
        raise ValueError(
            "No readable text was extracted. Check the file contents."
        )

    print(f"Extracted {len(text)} characters from {filename}.")
    print("Extracted text preview:", repr(text[:300]))

    return text


# --------------------------------------------------
# EMAIL ANALYSIS
# --------------------------------------------------

def analyze_email(email_text):
    email_text = (email_text or "").strip()

    if not email_text:
        raise ValueError(
            "Please enter email text or upload a document."
        )

    prediction_data = predict_phishing(email_model, email_text)

    prediction_data["email_text"] = email_text

    return prediction_data


# --------------------------------------------------
# URL ANALYSIS
# --------------------------------------------------

def analyze_url(url_text):
    url_text = (url_text or "").strip()

    if not url_text:
        raise ValueError("Please enter a website URL.")

    features = extract_url_features(url_text)

    if url_feature_columns:
        feature_frame = pd.DataFrame([features]).reindex(
            columns=url_feature_columns,
            fill_value=0
        )
    else:
        feature_frame = pd.DataFrame([features])

    prediction = url_model.predict(feature_frame)[0]

    if not hasattr(url_model, "predict_proba"):
        raise RuntimeError(
            "The loaded URL model does not support predict_proba()."
        )

    probabilities = url_model.predict_proba(feature_frame)[0]
    classes = list(getattr(url_model, "classes_", []))

    # Project URL model mapping: 0 = phishing, 1 = legitimate.
    if 0 not in classes or 1 not in classes:
        raise RuntimeError(
            "Expected URL model classes 0 (phishing) and 1 (legitimate), "
            f"got {classes}."
        )

    phishing_probability = (
        float(probabilities[classes.index(0)]) * 100
    )

    is_phishing = str(prediction).strip() == "0"

    if is_phishing:
        result = "Phishing URL"

        risk_level = (
            "High" if phishing_probability >= 80 else "Medium"
        )

        result_class = "danger"

        recommendation = (
            "Avoid visiting this URL or entering sensitive information. "
            "Verify it using a trusted security service."
        )

    else:
        result = "Likely Legitimate URL"

        risk_level = (
            "High" if phishing_probability >= 70
            else "Medium" if phishing_probability >= 30
            else "Low"
        )

        result_class = "safe"

        recommendation = (
            "The model classified this URL as likely legitimate. "
            "This does not guarantee that the website is safe."
        )

    return {
        "result": result,
        "result_class": result_class,
        "risk_level": risk_level,
        "prediction_probability": round(phishing_probability, 2),
        "probability_label": "Phishing probability",
        "recommendation": recommendation,
        "url_text": url_text,
    }


# --------------------------------------------------
# CHROME EXTENSION API
# --------------------------------------------------

@app.route("/api/analyze-email", methods=["POST"])
def api_analyze_email():
    """
    Analyze Gmail message text and extracted URLs.

    Expected JSON:
    {
        "email_text": "Email content",
        "urls": ["https://example.com"]
    }
    """

    try:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            return jsonify({
                "success": False,
                "error": "A valid JSON request is required."
            }), 400

        email_text = data.get("email_text", "")
        urls = data.get("urls", [])

        if not isinstance(email_text, str):
            return jsonify({
                "success": False,
                "error": "Email content must be text."
            }), 400

        email_text = email_text.strip()

        if not email_text:
            return jsonify({
                "success": False,
                "error": "No email content was received."
            }), 400

        if len(email_text) > 100000:
            return jsonify({
                "success": False,
                "error": "Email content exceeds the 100,000-character limit."
            }), 413

        if not isinstance(urls, list):
            return jsonify({
                "success": False,
                "error": "URLs must be provided as a list."
            }), 400

        if len(urls) > 50:
            return jsonify({
                "success": False,
                "error": "A maximum of 50 URLs can be analyzed at once."
            }), 400

        # Analyze the email using the existing trained email model.
        email_result = analyze_email(email_text)

        # Do not return the full email text to the extension.
        email_result.pop("email_text", None)

        # Analyze every submitted URL independently.
        url_results = []

        for submitted_url in urls:
            if (
                not isinstance(submitted_url, str)
                or not submitted_url.strip()
            ):
                continue

            url = submitted_url.strip()

            if len(url) > 2048:
                url_results.append({
                    "url_text": url[:200],
                    "result": "Not analyzed",
                    "result_class": "warning",
                    "risk_level": "Unknown",
                    "recommendation": (
                        "The URL exceeds the permitted length."
                    )
                })
                continue

            try:
                result = analyze_url(url)
                url_results.append(result)

            except Exception:
                app.logger.exception(
                    "URL analysis failed for a submitted URL."
                )

                url_results.append({
                    "url_text": url,
                    "result": "Analysis failed",
                    "result_class": "warning",
                    "risk_level": "Unknown",
                    "recommendation": (
                        "This URL could not be analyzed. "
                        "Treat it cautiously."
                    )
                })

        # Count URLs flagged by the URL model.
        phishing_urls = [
            item for item in url_results
            if item.get("result") == "Phishing URL"
        ]

        # --------------------------------------------------
        # UPDATED OVERALL RISK LOGIC
        # --------------------------------------------------

        # IMPORTANT:
        # A URL flagged by the URL model does not automatically
        # make the entire email High risk.
        #
        # The overall email risk comes from the email-text model.
        # URL findings are reported separately.

        overall_risk = email_result.get(
            "risk_level",
            "Unknown"
        )

        if phishing_urls:
            url_risk = "Review Required"
        else:
            url_risk = "No URLs flagged by the model"

        # Return email risk and URL risk as separate fields.
        return jsonify({
            "success": True,
            "email_analysis": email_result,
            "url_analyses": url_results,
            "overall_risk": overall_risk,
            "url_risk": url_risk,
            "urls_checked": len(url_results),
            "phishing_urls_found": len(phishing_urls)
        }), 200

    except Exception:
        app.logger.exception(
            "Chrome extension email analysis failed."
        )

        return jsonify({
            "success": False,
            "error": (
                "MailGuard could not complete the analysis. "
                "Check the Flask terminal for details."
            )
        }), 500


# --------------------------------------------------
# MAIN WEBSITE ROUTE
# --------------------------------------------------

def empty_context():
    return {
        "analysis_type": "email",
        "result": None,
        "result_class": "",
        "risk_level": "",
        "prediction_probability": 0,
        "probability_label": "Phishing probability",
        "recommendation": "",
        "email_text": "",
        "url_text": "",
        "error": None,
    }


@app.route("/", methods=["GET", "POST"])
def index():
    context = empty_context()

    if request.method == "POST":
        analysis_type = request.form.get(
            "analysis_type",
            "email"
        ).strip().lower()

        input_method = request.form.get(
            "input_method",
            "paste"
        ).strip().lower()

        context["analysis_type"] = analysis_type

        try:
            print("\n--- ANALYSIS REQUEST ---")
            print("Analysis type:", analysis_type)
            print("Input method:", input_method)
            print("File fields:", list(request.files.keys()))

            if analysis_type == "email":

                if input_method == "upload":
                    upload = request.files.get("email_file")

                    if upload is None or not upload.filename:
                        raise ValueError(
                            "Flask did not receive a file. Ensure the "
                            'HTML form uses enctype="multipart/form-data" '
                            'and the input name is "email_file".'
                        )

                    email_text = extract_uploaded_text(upload)

                elif input_method == "paste":
                    email_text = request.form.get(
                        "email_text",
                        ""
                    ).strip()

                else:
                    raise ValueError(
                        "Invalid email input method. "
                        "Select Paste Email or a file upload."
                    )

                context.update(analyze_email(email_text))

            elif analysis_type == "url":
                url_text = request.form.get(
                    "url_text",
                    ""
                ).strip()

                context.update(analyze_url(url_text))

            else:
                raise ValueError(
                    "Please select a valid analysis type."
                )

            print(
                "Analysis completed:",
                context.get("result")
            )

        except Exception as exc:
            app.logger.exception("Analysis failed")
            context["error"] = str(exc)

    return render_template(
        "index.html",
        **context
    )


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(413)
def file_too_large(_error):
    # Return JSON for API requests and HTML for website requests.
    if request.path.startswith("/api/"):
        return jsonify({
            "success": False,
            "error": "File or request is too large. Maximum size is 10 MB."
        }), 413

    context = empty_context()
    context["error"] = (
        "File is too large. Maximum upload size is 10 MB."
    )

    return render_template(
        "index.html",
        **context
    ), 413


@app.errorhandler(400)
def bad_request(_error):
    if request.path.startswith("/api/"):
        return jsonify({
            "success": False,
            "error": "The request could not be processed."
        }), 400

    context = empty_context()

    context["error"] = (
        "The request could not be processed. "
        "Check the form fields and try again."
    )

    return render_template(
        "index.html",
        **context
    ), 400


# --------------------------------------------------
# RUN APPLICATION
# --------------------------------------------------

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )