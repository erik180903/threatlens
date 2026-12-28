import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip } from "recharts";
import "./GraficaDona.css";

const COLORES = {
  phishing: "#4299e1",
  acceso_remoto: "#dd6b20",
  malware: "#c53030",
};

const ETIQUETA = {
  phishing: "Phishing",
  acceso_remoto: "Acceso remoto",
  malware: "Malware",
};

export function GraficaDona(props) {
  const alertas = props.alertas;

  let phishing = 0;
  let accesos = 0;
  let malware = 0;
  alertas.forEach(function (a) {
    if (a.tipo_amenaza === "phishing") { phishing = phishing + 1; }
    if (a.tipo_amenaza === "acceso_remoto") { accesos = accesos + 1; }
    if (a.tipo_amenaza === "malware") { malware = malware + 1; }
  });

  const total = phishing + accesos + malware;

  const datos = [
    { clave: "phishing", nombre: ETIQUETA.phishing, valor: phishing },
    { clave: "acceso_remoto", nombre: ETIQUETA.acceso_remoto, valor: accesos },
    { clave: "malware", nombre: ETIQUETA.malware, valor: malware },
  ];

  function porcentaje(valor) {
    if (total === 0) {
      return "0%";
    }
    return Math.round((valor / total) * 100) + "%";
  }

  return (
    <div className="dona">
      <h3 className="dona__titulo">Distribución por tipo</h3>
      <div className="dona__cuerpo">
        <div className="dona__grafica">
          <ResponsiveContainer width="100%" height={180}>
            <PieChart>
              <Pie
                data={datos}
                dataKey="valor"
                nameKey="nombre"
                innerRadius={50}
                outerRadius={80}
                paddingAngle={2}
              >
                {datos.map(function (d) {
                  return <Cell key={d.clave} fill={COLORES[d.clave]} />;
                })}
              </Pie>
              <Tooltip />
            </PieChart>
          </ResponsiveContainer>
          <div className="dona__centro">
            <span className="dona__centro-num">{total}</span>
            <span className="dona__centro-txt">Total</span>
          </div>
        </div>

        <ul className="dona__leyenda">
          {datos.map(function (d) {
            return (
              <li key={d.clave} className="dona__item">
                <span className="dona__punto" style={{ background: COLORES[d.clave] }}></span>
                <span className="dona__nombre">{d.nombre}</span>
                <span className="dona__pct">{porcentaje(d.valor)}</span>
              </li>
            );
          })}
        </ul>
      </div>
    </div>
  );
}