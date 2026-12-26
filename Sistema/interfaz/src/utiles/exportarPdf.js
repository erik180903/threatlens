import { jsPDF } from "jspdf";
import autoTable from "jspdf-autotable";
import { formatearFecha } from "./fecha";

// Traduce los valores internos a texto legible para el reporte.
const VECTOR_TEXTO = {
  phishing: "Phishing",
  acceso_remoto: "Acceso remoto",
  malware: "Archivo malicioso",
};

const NIVEL_TEXTO = {
  alto: "Alto riesgo",
  medio: "Riesgo medio",
  bajo: "Riesgo bajo",
};

// Recibe las alertas visibles y algunos datos (quien exporta, el rango) y
// descarga un PDF con encabezado, resumen y tabla.
export function exportarAlertasPdf(alertas, meta) {
  const doc = new jsPDF();

  // --- Encabezado ---
  doc.setFontSize(16);
  doc.text("ThreatLens — Reporte de alertas", 14, 18);

  doc.setFontSize(10);
  doc.setTextColor(110);
  const generado = new Date().toLocaleString("es-MX");
  doc.text("Generado: " + generado, 14, 26);
  doc.text("Usuario: " + (meta.usuario || "—"), 14, 31);

  let rango = "Rango: todas las fechas";
  if (meta.desde !== "" || meta.hasta !== "") {
    const d = meta.desde !== "" ? meta.desde : "inicio";
    const h = meta.hasta !== "" ? meta.hasta : "hoy";
    rango = "Rango: " + d + " a " + h;
  }
  doc.text(rango, 14, 36);

  // --- Resumen ---
  let phishing = 0;
  let accesos = 0;
  let malware = 0;
  alertas.forEach(function (a) {
    if (a.tipo_amenaza === "phishing") { phishing = phishing + 1; }
    if (a.tipo_amenaza === "acceso_remoto") { accesos = accesos + 1; }
    if (a.tipo_amenaza === "malware") { malware = malware + 1; }
  });

  doc.setTextColor(30);
  doc.text(
    "Total: " + alertas.length + "    Phishing: " + phishing +
    "    Accesos remotos: " + accesos + "    Archivos maliciosos: " + malware,
    14, 44
  );

  // --- Tabla ---
  const filas = alertas.map(function (a) {
    const vector = VECTOR_TEXTO[a.tipo_amenaza] || a.tipo_amenaza;
    const nivel = NIVEL_TEXTO[a.nivel_severidad] || a.nivel_severidad;
    return [formatearFecha(a.fecha), a.descripcion, vector, a.equipo, nivel];
  });

  autoTable(doc, {
    startY: 50,
    head: [["Fecha", "Descripción", "Vector", "Equipo", "Riesgo"]],
    body: filas,
    styles: { fontSize: 8, cellPadding: 2 },
    headStyles: { fillColor: [20, 184, 166] },
    columnStyles: { 1: { cellWidth: 70 } },
  });

  // --- Guardar ---
  const nombre = "reporte-alertas-" + new Date().toISOString().slice(0, 10) + ".pdf";
  doc.save(nombre);
}