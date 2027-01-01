// Saves text made in this tab as a file. Nothing is sent anywhere.
export function saveText(fileName, mimeType, text) {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([text], { type: mimeType }));
    link.download = fileName;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 10000);
}

export function saveDrawing(fileName, elementId) {
    const drawing = document.getElementById(elementId).cloneNode(true);
    drawing.querySelectorAll("[data-screen-only]").forEach(part => part.remove());
    saveText(fileName, "image/svg+xml", new XMLSerializer().serializeToString(drawing));
}
