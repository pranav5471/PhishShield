from flask import Flask, render_template, request
from phish_shield import PhishShieldEngine

app = Flask(__name__)
engine = PhishShieldEngine()

@app.route('/', methods=['GET', 'POST'])
def index():
    result = None
    form_data = {
        "sender": "support@paypal-security-alert.xyz",
        "reply_to": "hacker-collector@evil-domain.com",
        "spf": "FAIL",
        "dkim": "FAIL",
        "subject": "URGENT: Your Account Has Been Suspended!",
        "body": "Dear User, We detected unauthorized activity on your account. You must verify your billing credentials immediately or your account will be deleted in 24 hours. Click here to restore access: http://192.168.1.50/paypal-secure/login-update.php"
    }

    if request.method == 'POST':
        sender = request.form.get('sender', '')
        reply_to = request.form.get('reply_to', '')
        spf = request.form.get('spf', 'PASS')
        dkim = request.form.get('dkim', 'PASS')
        subject = request.form.get('subject', '')
        body = request.form.get('body', '')

        form_data = {
            "sender": sender,
            "reply_to": reply_to,
            "spf": spf,
            "dkim": dkim,
            "subject": subject,
            "body": body
        }

        email_payload = {
            "subject": subject,
            "body": body,
            "headers": {
                "From": sender,
                "Reply-To": reply_to,
                "SPF": spf,
                "DKIM": dkim
            }
        }

        result = engine.inspect_email(email_payload)

    return render_template('index.html', result=result, form_data=form_data)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)