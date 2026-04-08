import flask
import list_emails

app = flask.Flask(__name__)

@app.route("/")
def homepage():
    return flask.render_template("index.html")

@app.route("/analyze-text", methods=["POST"])
def analyze_text():
    email_text = flask.request.form.get("email_text", "")
    result = list_emails.analyze_email_text(email_text)
    return flask.jsonify(result)

@app.route("/analyze-file", methods=["POST"])
def analyze_file():
    uploaded_file = flask.request.files.get("email_file")

    if not uploaded_file:
        return flask.jsonify({"error": "No file uploaded"}), 400

    file_bytes = uploaded_file.read()
    result = list_emails.analyze_eml_bytes(file_bytes)
    return flask.jsonify(result)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)