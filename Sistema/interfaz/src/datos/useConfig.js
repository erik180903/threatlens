import { useEffect, useState } from "react";

// Lee y guarda el intervalo de analisis (RF02) desde /api/config.
export function useConfig() {
  const estadoIntervalo = useState(15);
  const intervalo = estadoIntervalo[0];
  const ponIntervalo = estadoIntervalo[1];

  const estadoCargando = useState(true);
  const cargando = estadoCargando[0];
  const ponCargando = estadoCargando[1];

  function leerToken() {
    const sesionCruda = localStorage.getItem("tl_sesion");
    const sesion = sesionCruda ? JSON.parse(sesionCruda) : null;
    return sesion ? sesion.token : "";
  }

  useEffect(function () {
    let vigente = true;

    async function cargar() {
      try {
        const respuesta = await fetch("/api/config", {
          headers: { Authorization: "Bearer " + leerToken() },
        });
        if (respuesta.ok) {
          const datos = await respuesta.json();
          if (vigente && datos.intervalo_min) {
            ponIntervalo(datos.intervalo_min);
          }
        }
      } catch (e) {
        // Si falla, se queda con el valor por defecto (15).
      }
      if (vigente) {
        ponCargando(false);
      }
    }

    cargar();

    return function () {
      vigente = false;
    };
  }, []);

  // Guarda el nuevo intervalo. El backend valida que sea admin.
  async function guardar(nuevo) {
    const respuesta = await fetch("/api/config", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer " + leerToken(),
      },
      body: JSON.stringify({ intervalo_min: nuevo }),
    });
    if (!respuesta.ok) {
      throw new Error("No se pudo guardar el intervalo.");
    }
    ponIntervalo(nuevo);
  }

  return { intervalo, cargando, guardar };
}