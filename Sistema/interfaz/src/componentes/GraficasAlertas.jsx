import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from "recharts";
import "./GraficasAlertas.css";

// Cuenta alertas por dia en los ultimos 30 dias.
function porDia(alertas) {
  const limite = Date.now() - 30 * 24 * 60 * 60 * 1000;
  const conteo = {};
  alertas.forEach(function (a) {
    const fecha = String(a.fecha || "");
    const t = Date.parse(fecha);
    if (isNaN(t) || t < limite) {
      return;
    }
    const dia = fecha.slice(0, 10);
    conteo[dia] = (conteo[dia] || 0) + 1;
  });
  const dias = Object.keys(conteo).sort();
  return dias.map(function (d) {
    return { dia: d.slice(5), total: conteo[d] };
  });
}

// Cuenta alertas agrupadas por un campo (tipo_amenaza o nivel_severidad).
function porCampo(alertas, campo) {
  const conteo = {};
  alertas.forEach(function (a) {
    const v = a[campo] || "?";
    conteo[v] = (conteo[v] || 0) + 1;
  });
  return Object.keys(conteo).map(function (k) {
    return { nombre: k, total: conteo[k] };
  });
}

const COLOR_NIVEL = { alto: "#c53030", medio: "#dd6b20", bajo: "#38a169" };

export function GraficasAlertas(props) {
  const alertas = props.alertas;
  const serieDia = porDia(alertas);
  const serieVector = porCampo(alertas, "tipo_amenaza");
  const serieNivel = porCampo(alertas, "nivel_severidad");

  return (
    <section className="graficas">
      <div className="graficas__tarjeta">
        <h3 className="graficas__titulo">Alertas por día (últimos 30 días)</h3>
        <ResponsiveContainer width="100%" height={200}>
          <BarChart data={serieDia}>
            <XAxis dataKey="dia" tick={{ fill: "#9aa", fontSize: 11 }} />
            <YAxis allowDecimals={false} tick={{ fill: "#9aa", fontSize: 11 }} />
            <Tooltip />
            <Bar dataKey="total" fill="#3b82f6" />
          </BarChart>
        </ResponsiveContainer>
      </div>

      <div className="graficas__tarjeta">
        <h3 className="graficas__titulo">Por vector</h3>
        <ResponsiveContainer width="100%" height={200}>
          <BarChart data={serieVector}>
            <XAxis dataKey="nombre" tick={{ fill: "#9aa", fontSize: 11 }} />
            <YAxis allowDecimals={false} tick={{ fill: "#9aa", fontSize: 11 }} />
            <Tooltip />
            <Bar dataKey="total" fill="#8b5cf6" />
          </BarChart>
        </ResponsiveContainer>
      </div>

      <div className="graficas__tarjeta">
        <h3 className="graficas__titulo">Por severidad</h3>
        <ResponsiveContainer width="100%" height={200}>
          <BarChart data={serieNivel}>
            <XAxis dataKey="nombre" tick={{ fill: "#9aa", fontSize: 11 }} />
            <YAxis allowDecimals={false} tick={{ fill: "#9aa", fontSize: 11 }} />
            <Tooltip />
            <Bar dataKey="total">
              {serieNivel.map(function (d, i) {
                return <Cell key={i} fill={COLOR_NIVEL[d.nombre] || "#3b82f6"} />;
              })}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}