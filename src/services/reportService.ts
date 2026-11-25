// TEMPERA Report Generator Service (PDF & Excel compatible con Windows Desktop)
import * as XLSX from 'xlsx';
import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import type { TemperatureRecord } from '@/core/types';

export const reportService = {
  /**
   * Exporta un conjunto de registros de temperatura a formato Microsoft Excel (.xlsx)
   */
  exportToExcel: (
    records: TemperatureRecord[],
    filename: string = 'TEMPERA_Reporte_Temperaturas.xlsx'
  ): void => {
    const data = records.map((r, idx) => ({
      Nro: idx + 1,
      Fecha_Hora: new Date(r.recorded_at).toLocaleString('es-CO'),
      Equipo: r.equipment_name || 'N/A',
      Termómetro: r.thermometer_name || 'N/A',
      Temp_Medida_C: r.measured_temperature,
      Calibracion_C: r.calibration_applied,
      Temp_Final_C: r.final_temperature,
      Estado: r.status.toUpperCase(),
      Tipo_Toma: r.measurement_type,
      Responsable: r.user_name || r.user_id,
      Observaciones: r.notes || '',
    }));

    const worksheet = XLSX.utils.json_to_sheet(data);
    const workbook = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(workbook, worksheet, 'Temperaturas');

    // Auto-ajuste de ancho de columnas
    worksheet['!cols'] = [
      { wch: 6 },
      { wch: 20 },
      { wch: 25 },
      { wch: 28 },
      { wch: 14 },
      { wch: 14 },
      { wch: 14 },
      { wch: 12 },
      { wch: 14 },
      { wch: 20 },
      { wch: 30 },
    ];

    XLSX.writeFile(workbook, filename);
  },

  /**
   * Genera un reporte formal en PDF auditable con encabezado institucional y tabla
   */
  exportToPDF: (
    records: TemperatureRecord[],
    title: string = 'Reporte de Control de Temperaturas'
  ): void => {
    const doc = new jsPDF({
      orientation: 'portrait',
      unit: 'mm',
      format: 'a4',
    });

    // Encabezado institucional TEMPERA
    doc.setFillColor(13, 148, 136); // Teal corporativo TEMPERA
    doc.rect(0, 0, 210, 24, 'F');

    doc.setTextColor(255, 255, 255);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(16);
    doc.text('TEMPERA — Sistema de Control de Temperaturas', 14, 12);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.text('Auditoría y Trazabilidad de Cadena de Frío', 14, 18);

    doc.setTextColor(50, 50, 50);
    doc.setFontSize(12);
    doc.setFont('helvetica', 'bold');
    doc.text(title, 14, 34);

    doc.setFontSize(9);
    doc.setFont('helvetica', 'normal');
    doc.text(`Fecha de emisión: ${new Date().toLocaleString('es-CO')}`, 14, 40);
    doc.text(`Total registros: ${records.length}`, 140, 40);

    const tableRows = records.map((r, i) => [
      (i + 1).toString(),
      new Date(r.recorded_at).toLocaleDateString('es-CO') +
        ' ' +
        new Date(r.recorded_at).toLocaleTimeString('es-CO', { hour: '2-digit', minute: '2-digit' }),
      r.equipment_name || 'N/A',
      r.thermometer_name || 'N/A',
      `${r.final_temperature.toFixed(1)} °C`,
      r.status.toUpperCase(),
      r.notes || '-',
    ]);

    autoTable(doc, {
      startY: 46,
      head: [['#', 'Fecha/Hora', 'Equipo', 'Termómetro', 'Temp.', 'Estado', 'Notas']],
      body: tableRows,
      theme: 'striped',
      headStyles: {
        fillColor: [15, 118, 110], // Deep Teal
        textColor: 255,
        fontStyle: 'bold',
        fontSize: 8,
      },
      styles: {
        fontSize: 8,
        cellPadding: 2,
      },
      columnStyles: {
        0: { cellWidth: 8 },
        1: { cellWidth: 30 },
        2: { cellWidth: 35 },
        3: { cellWidth: 40 },
        4: { cellWidth: 18, halign: 'right' },
        5: { cellWidth: 20, halign: 'center' },
        6: { cellWidth: 'auto' },
      },
    });

    doc.save('TEMPERA_Reporte_Auditoria.pdf');
  },
};
