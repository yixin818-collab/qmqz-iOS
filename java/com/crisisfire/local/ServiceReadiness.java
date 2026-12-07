package com.crisisfire.local;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;

/**
 * Cloud-capable ServiceReadiness preserving public requireReady() signature
 * without restricting endpoints to loopback/LAN addresses.
 */
public final class ServiceReadiness {
    private ServiceReadiness() {
    }

    public static void requireReady(String host, int port, int timeoutMs) throws IOException {
        String[] parts = readEndpoints(host, port, timeoutMs);
        InetAddress addr = resolveAddress(parts[0]);
        int gsPort = parsePort(parts[1]);
        int roomPort = parsePort(parts[2]);
        ping(addr, gsPort, timeoutMs, "GS");
        ping(addr, roomPort, timeoutMs, "Room");
    }

    private static String[] readEndpoints(String host, int port, int timeoutMs) throws IOException {
        Socket sock = new Socket();
        try {
            InetAddress addr = resolveAddress(host);
            sock.connect(new InetSocketAddress(addr, port), timeoutMs);
            sock.setSoTimeout(timeoutMs);
            String req = "GET /android13/connectionInfo HTTP/1.0\r\nHost: " + host + ":" + port
                    + "\r\nConnection: close\r\n\r\n";
            sock.getOutputStream().write(req.getBytes("UTF-8"));
            sock.getOutputStream().flush();
            BufferedInputStream in = new BufferedInputStream(sock.getInputStream());
            String status = readLine(in);
            String[] tokens = status.split(" ", 3);
            if (tokens.length < 2 || !tokens[0].startsWith("HTTP/") || !"200".equals(tokens[1])) {
                throw new IOException("Bootstrap connectionInfo did not return HTTP 200");
            }
            int headerCount = 0;
            while (!readLine(in).isEmpty()) {
                headerCount++;
                if (headerCount > 32) {
                    throw new IOException("Too many bootstrap headers");
                }
            }
            String body = readLine(in).trim();
            String[] parts = body.split("\\+", -1);
            if (parts.length != 3) {
                throw new IOException("Invalid bootstrap connectionInfo");
            }
            return parts;
        } finally {
            sock.close();
        }
    }

    private static String readLine(BufferedInputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int b;
        while ((b = in.read()) != -1) {
            if (b == 10) {
                return out.toString("UTF-8").trim();
            }
            if (out.size() == 4096) {
                throw new IOException("Bootstrap line too long");
            }
            out.write(b);
        }
        throw new IOException("Truncated bootstrap response");
    }

    private static int parsePort(String s) throws IOException {
        try {
            int p = Integer.parseInt(s);
            if (p <= 0 || p > 65535) {
                throw new IOException("Advertised port is out of range");
            }
            return p;
        } catch (NumberFormatException e) {
            throw new IOException("Invalid advertised port", e);
        }
    }

    private static InetAddress resolveAddress(String host) throws IOException {
        if (host == null || host.isEmpty()) {
            throw new IOException("Empty server host");
        }
        return InetAddress.getByName(host);
    }

    private static int compact(DataInputStream in) throws IOException {
        int b0 = in.readUnsignedByte();
        if (b0 < 64) {
            return b0;
        }
        if (b0 >= 128 && b0 < 192) {
            return ((b0 & 63) << 8) | in.readUnsignedByte();
        }
        if (b0 >= 192 && b0 < 224) {
            return ((b0 & 31) << 24)
                    | (in.readUnsignedByte() << 16)
                    | (in.readUnsignedByte() << 8)
                    | in.readUnsignedByte();
        }
        if (b0 == 224) {
            return in.readInt();
        }
        throw new IOException("Invalid xio compact integer");
    }

    private static void ping(InetAddress addr, int port, int timeoutMs, String name) throws IOException {
        Socket sock = new Socket();
        try {
            sock.connect(new InetSocketAddress(addr, port), timeoutMs);
            sock.setSoTimeout(timeoutMs);
            byte[] probe = new byte[]{(byte) 0xc0, 0x0b, 0x00, 0x03, 0x00};
            sock.getOutputStream().write(probe);
            sock.getOutputStream().flush();
            DataInputStream dis = new DataInputStream(new BufferedInputStream(sock.getInputStream()));
            for (int i = 0; i < 4; i++) {
                int type = compact(dis);
                int len = compact(dis);
                if (len < 0 || len > 4096) {
                    throw new IOException("Invalid readiness frame length");
                }
                if (type == 0x000b0004) {
                    if (len != 8 || dis.readLong() <= 0L) {
                        throw new IOException("Invalid ScPing reply");
                    }
                    return;
                }
                byte[] skip = new byte[len];
                dis.readFully(skip);
            }
            throw new IOException("No ScPing reply");
        } catch (IOException e) {
            throw new IOException(name + " endpoint is not ready at " + addr.getHostAddress() + ":" + port, e);
        } finally {
            sock.close();
        }
    }
}
