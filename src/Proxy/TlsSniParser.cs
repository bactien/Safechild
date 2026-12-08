using System.Text;

namespace WebGuard.Proxy;

/// <summary>
/// Parses the Server Name Indication (SNI) hostname from a TLS ClientHello record
/// without terminating TLS or installing any root CA certificate.
/// </summary>
public static class TlsSniParser
{
    public static string? TryExtractSni(ReadOnlySpan<byte> data)
    {
        // TLS Record Header (5 bytes): ContentType=22 (Handshake), Version (2), Length (2)
        if (data.Length < 5 || data[0] != 0x16)
        {
            return null;
        }

        int recordLen = (data[3] << 8) | data[4];
        int recordEnd = Math.Min(data.Length, 5 + recordLen);
        int pos = 5;

        // Handshake Header (4 bytes): HandshakeType=1 (ClientHello), Length (3 bytes)
        if (pos + 4 > recordEnd || data[pos] != 0x01)
        {
            return null;
        }
        pos += 4;

        // ClientHello: ClientVersion (2) + Random (32)
        if (pos + 34 > recordEnd)
        {
            return null;
        }
        pos += 34;

        // SessionID length (1) + SessionID
        if (pos + 1 > recordEnd)
        {
            return null;
        }
        int sessionIdLen = data[pos];
        pos += 1 + sessionIdLen;

        // CipherSuites length (2) + CipherSuites
        if (pos + 2 > recordEnd)
        {
            return null;
        }
        int cipherLen = (data[pos] << 8) | data[pos + 1];
        pos += 2 + cipherLen;

        // CompressionMethods length (1) + CompressionMethods
        if (pos + 1 > recordEnd)
        {
            return null;
        }
        int compLen = data[pos];
        pos += 1 + compLen;

        // Extensions length (2)
        if (pos + 2 > recordEnd)
        {
            return null;
        }
        int extTotalLen = (data[pos] << 8) | data[pos + 1];
        pos += 2;
        int extEnd = Math.Min(recordEnd, pos + extTotalLen);

        while (pos + 4 <= extEnd)
        {
            int extType = (data[pos] << 8) | data[pos + 1];
            int extLen = (data[pos + 2] << 8) | data[pos + 3];
            pos += 4;

            if (pos + extLen > extEnd)
            {
                return null;
            }

            // Extension 0x0000 = server_name
            if (extType == 0x0000 && extLen >= 5)
            {
                int listLen = (data[pos] << 8) | data[pos + 1];
                int p = pos + 2;
                int listEnd = Math.Min(pos + extLen, p + listLen);

                while (p + 3 <= listEnd)
                {
                    byte nameType = data[p];
                    int nameLen = (data[p + 1] << 8) | data[p + 2];
                    p += 3;

                    if (p + nameLen > listEnd)
                    {
                        return null;
                    }

                    if (nameType == 0x00 && nameLen > 0)
                    {
                        return Encoding.ASCII.GetString(data.Slice(p, nameLen));
                    }

                    p += nameLen;
                }
            }

            pos += extLen;
        }

        return null;
    }
}

