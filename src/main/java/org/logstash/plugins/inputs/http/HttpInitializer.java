package org.logstash.plugins.inputs.http;

import io.netty.channel.ChannelInitializer;
import io.netty.channel.ChannelPipeline;
import io.netty.channel.socket.SocketChannel;
import io.netty.handler.codec.http.HttpContentDecompressor;
import io.netty.handler.codec.http.HttpObjectAggregator;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpServerCodec;
import io.netty.handler.ssl.SslHandler;
import org.logstash.plugins.inputs.http.util.ExecutionObserver;
import org.logstash.plugins.inputs.http.util.ExecutionObservingMessageHandler;
import org.logstash.plugins.inputs.http.util.RejectWhenBlockedInboundHandler;
import org.logstash.plugins.inputs.http.util.SslHandlerProvider;
import org.logstash.plugins.inputs.http.util.WireLogger;

import java.time.Duration;
import java.util.concurrent.ThreadPoolExecutor;

/**
 * Created by joaoduarte on 11/10/2017.
 */
public class HttpInitializer extends ChannelInitializer<SocketChannel> {
    private final IMessageHandler messageHandler;
    private SslHandlerProvider sslHandlerProvider;
    private boolean exposeTlsPeerInfo = false;
    private final int maxContentLength;
    private final HttpResponseStatus responseStatus;
    private final byte[] responseContent;
    private final ThreadPoolExecutor executorGroup;

    private final ExecutionObserver executionObserver = new ExecutionObserver();

    public HttpInitializer(IMessageHandler messageHandler, ThreadPoolExecutor executorGroup,
                           int maxContentLength, HttpResponseStatus responseStatus,
                           byte[] responseContent) {
        this.messageHandler = new ExecutionObservingMessageHandler(executionObserver, messageHandler);
        this.executorGroup = executorGroup;
        this.maxContentLength = maxContentLength;
        this.responseStatus = responseStatus;
        this.responseContent = responseContent;
    }

    protected void initChannel(SocketChannel socketChannel) throws Exception {
        ChannelPipeline pipeline = socketChannel.pipeline();

        if(sslHandlerProvider != null) {
            SslHandler sslHandler = sslHandlerProvider.getSslHandler(socketChannel.alloc());
            pipeline.addLast(sslHandler);
        }

        final int dumpSize = WireLogger.readDumpSizeProperty();

        pipeline.addLast(new WireLogger(dumpSize));
        pipeline.addLast(new HttpServerCodec());
        pipeline.addLast(new RejectWhenBlockedInboundHandler(executionObserver, Duration.ofSeconds(10)));
        pipeline.addLast(new HttpContentDecompressor());
        pipeline.addLast(new HttpObjectAggregator(maxContentLength));
        pipeline.addLast(new HttpServerHandler(messageHandler.copy(), executorGroup, responseStatus, responseContent, exposeTlsPeerInfo));
    }

    /** Makes the details of the client certificate available to the message handler (requires SSL). */
    public void enableTlsPeerInfo() {
        this.exposeTlsPeerInfo = true;
    }

    public void enableSSL(SslHandlerProvider sslHandlerProvider) {
        this.sslHandlerProvider = sslHandlerProvider;
    }
}

