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

const ORIGEN_TEXTO = {
  modelo: "Modelo supervisado",
  regla: "Regla determinista",
  "modelo+regla": "Modelo y regla",
};

// Escribe un texto largo partiendolo en lineas y, si se acaba la hoja,
// agrega una pagina. Devuelve la nueva posicion vertical (y).
function escribirParrafo(doc, texto, x, y, ancho, alturaLinea) {
  const lineas = doc.splitTextToSize(texto, ancho);
  lineas.forEach(function (linea) {
    if (y > 280) {
      doc.addPage();
      y = 20;
    }
    doc.text(linea, x, y);
    y = y + alturaLinea;
  });
  return y;
}

// Reporte de UNA sola alerta, con su detalle y sus recomendaciones.
export function exportarAlertaPdf(alerta) {
  const doc = new jsPDF();
  const resultado = alerta.resultado_analisis || {};
  const ancho = 180;
  let y = 18;

  // --- Titulo ---
  doc.setFontSize(16);
  doc.setTextColor(20);
  doc.text("ThreatLens — Detalle de alerta", 14, y);
  y = y + 10;

  // --- Datos clave ---
  const vector = VECTOR_TEXTO[alerta.tipo_amenaza] || alerta.tipo_amenaza;
  const nivel = NIVEL_TEXTO[alerta.nivel_severidad] || alerta.nivel_severidad;
  const deteccion = ORIGEN_TEXTO[resultado.origen_deteccion] || resultado.origen_deteccion || "—";

  doc.setFontSize(10);
  doc.setTextColor(60);
  y = escribirParrafo(doc, "Fecha: " + formatearFecha(alerta.fecha), 14, y, ancho, 5);
  y = escribirParrafo(doc, "Equipo: " + (alerta.equipo || "—"), 14, y, ancho, 5);
  y = escribirParrafo(doc, "Vector: " + vector, 14, y, ancho, 5);
  y = escribirParrafo(doc, "Severidad: " + nivel, 14, y, ancho, 5);
  if (resultado.probabilidad !== undefined && resultado.probabilidad !== null && resultado.probabilidad !== "") {
    y = escribirParrafo(doc, "Probabilidad: " + resultado.probabilidad, 14, y, ancho, 5);
  }
  y = escribirParrafo(doc, "Detección: " + deteccion, 14, y, ancho, 5);
  y = y + 5;

  // --- Descripcion ---
  doc.setFontSize(12);
  doc.setTextColor(20);
  y = escribirParrafo(doc, "Descripción", 14, y, ancho, 6);
  doc.setFontSize(10);
  doc.setTextColor(60);
  y = escribirParrafo(doc, alerta.descripcion || "—", 14, y, ancho, 5);
  y = y + 5;

  // --- Por que se disparo ---
  const motivos = alerta.motivos || [];
  if (motivos.length > 0) {
    doc.setFontSize(12);
    doc.setTextColor(20);
    y = escribirParrafo(doc, "Por qué se disparó", 14, y, ancho, 6);
    doc.setFontSize(10);
    doc.setTextColor(60);
    motivos.forEach(function (m) {
      y = escribirParrafo(doc, "•  " + m, 16, y, ancho - 2, 5);
    });
    y = y + 5;
  }

  // --- MITRE ---
  const mitre = alerta.mitre || [];
  if (mitre.length > 0) {
    doc.setFontSize(12);
    doc.setTextColor(20);
    y = escribirParrafo(doc, "Técnicas MITRE ATT&CK", 14, y, ancho, 6);
    doc.setFontSize(10);
    doc.setTextColor(60);
    mitre.forEach(function (t) {
      y = escribirParrafo(doc, "•  " + t.id + " — " + t.nombre, 16, y, ancho - 2, 5);
    });
    y = y + 5;
  }

  // --- Recomendaciones ---
  let lista = [];
  if (Array.isArray(alerta.recomendaciones)) {
    lista = alerta.recomendaciones;
  } else if (alerta.recomendaciones && Array.isArray(alerta.recomendaciones.lista)) {
    lista = alerta.recomendaciones.lista;
  }

  doc.setFontSize(12);
  doc.setTextColor(20);
  y = escribirParrafo(doc, "Recomendaciones", 14, y, ancho, 6);
  doc.setFontSize(10);
  doc.setTextColor(60);
  if (lista.length === 0) {
    y = escribirParrafo(doc, "Sin recomendaciones generadas para esta alerta.", 14, y, ancho, 5);
  } else {
    lista.forEach(function (texto, i) {
      y = escribirParrafo(doc, (i + 1) + ".  " + texto, 16, y, ancho - 2, 5);
      y = y + 1;
    });
  }

  // --- Guardar ---
  const idTexto = alerta.id ? ("-" + alerta.id) : "";
  doc.save("alerta" + idTexto + ".pdf");
}