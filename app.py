from flask import Flask, render_template, request
from flask_sqlalchemy import SQLAlchemy
import os

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///thermo.db'
db = SQLAlchemy(app)

class Calcul(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    x1 = db.Column(db.Float)
    p_bulle = db.Column(db.Float)
    y1 = db.Column(db.Float)

# Create tables when app starts
with app.app_context():
    db.create_all()

@app.route('/', methods=['GET', 'POST'])
def index():
    res = None
    if request.method == 'POST':
        x1 = float(request.form['x1'])
        x2 = float(request.form['x2'])
        p1_sat, p2_sat = 101.3, 40
        
        p_bulle = (x1 * p1_sat) + (x2 * p2_sat)
        y1 = (x1 * p1_sat) / p_bulle
        y2 = 1 - y1
        
        nouveau_calcul = Calcul(x1=x1, p_bulle=p_bulle, y1=y1)
        db.session.add(nouveau_calcul)
        db.session.commit()
        
        res = {'p_bulle': p_bulle, 'y1': y1, 'y2': y2}
    
    tous_les_calculs = Calcul.query.order_by(Calcul.id.desc()).all()
    return render_template('index.html', result=res, historique=tous_les_calculs)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port, debug=False)
