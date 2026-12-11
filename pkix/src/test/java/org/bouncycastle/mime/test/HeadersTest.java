package org.bouncycastle.mime.test;

import java.io.ByteArrayInputStream;
import java.io.IOException;

import junit.framework.TestCase;
import org.bouncycastle.mime.Headers;
import org.bouncycastle.util.Strings;

public class HeadersTest
    extends TestCase
{
    private static Headers fromStream(String headerBlock)
        throws IOException
    {
        return new Headers(new ByteArrayInputStream(Strings.toByteArray(headerBlock)), "7bit");
    }

    /**
     * Continuation lines were joined with String concatenation, which copies the whole header so
     * far for each line, so parsing a folded header was quadratic in its length: a 1 MB header block
     * of short continuation lines took about 17 seconds. The header block is the message's own
     * bytes and nothing bounds it, so this was attacker-controlled CPU.
     */
    public void testLongFoldedHeaderStaysLinear()
        throws IOException
    {
        int lines = 200000;
        StringBuilder sb = new StringBuilder("Content-Type: text/plain\r\nX-Folded: start\r\n");
        for (int i = 0; i < lines; i++)
        {
            sb.append(" 12345678\r\n");
        }
        sb.append("\r\nbody");

        long start = System.currentTimeMillis();

        Headers h = fromStream(sb.toString());

        long elapsed = System.currentTimeMillis() - start;

        // concatenating this is ~60s; appending it is milliseconds
        assertTrue("parsing took " + elapsed + "ms", elapsed < 10000L);

        String value = h.getValues("X-Folded")[0];
        assertEquals("start".length() + lines * 8, value.length());
        assertTrue(value.startsWith("start12345678"));
        assertTrue(value.endsWith("1234567812345678"));
        assertEquals("text/plain", h.getContentType());
    }

    /** The compatibility assertion: well-formed header blocks are unchanged. */
    public void testWellFormedHeadersUnchanged()
        throws IOException
    {
        Headers h = fromStream("Content-Type: multipart/mixed;\r\n\tboundary=\"abc\"\r\n"
            + "Content-Transfer-Encoding: base64\r\nX-One: a\r\nX-One: b\r\n\r\n");

        assertTrue(h.isMultipart());
        assertEquals("abc", h.getBoundary());
        assertEquals("multipart/mixed", h.getContentType());
        assertEquals("base64", h.getContentTransferEncoding());
        String[] ones = h.getValues("X-One");
        assertEquals(2, ones.length);
        assertEquals("a", ones[0]);
        assertEquals("b", ones[1]);
    }
}
