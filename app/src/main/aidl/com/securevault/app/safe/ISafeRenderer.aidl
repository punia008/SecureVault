package com.securevault.app.safe;

/**
 * The sealed viewer (SafeRenderService, an isolated process: no internet, no files, no permissions).
 * It only ever returns raw pixels, so the app never parses the shared file itself.
 */
interface ISafeRenderer {
    /** Opens a PDF. Returns the page count, or -1 (broken), -2 (password protected). */
    int openPdf(in ParcelFileDescriptor pdf);

    /** Draws one page of the open PDF into dest as raw pixels (SafePixels format). False on error. */
    boolean renderPdfPage(int index, int maxWidth, in ParcelFileDescriptor dest);

    void closePdf();

    /** Decodes a picture into dest as raw pixels (SafePixels format). Returns "" or what went wrong. */
    String decodeImage(in ParcelFileDescriptor input, int maxSide, in ParcelFileDescriptor dest);

    /** Proof for "Test my protection": tries to reach the internet, a private file, contacts and storage. */
    List<String> sealCheck(String privateFile);
}
