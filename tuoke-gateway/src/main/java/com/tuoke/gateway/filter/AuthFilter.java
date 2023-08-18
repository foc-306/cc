package com.tuoke.gateway.filter;

import cn.hutool.core.util.ObjectUtil;
import cn.hutool.core.util.StrUtil;
import com.tuoke.common.constant.Constants;
import com.tuoke.common.constant.HttpConstants;
import com.tuoke.common.constant.JWTConst;
import com.tuoke.common.constant.SecurityClaimConst;
import com.tuoke.common.redis.service.RedisService;
import com.tuoke.common.utils.JwtKit;
import com.tuoke.common.utils.ServletUtils;
import com.tuoke.common.utils.StringUtils;
import com.tuoke.gateway.config.properties.IgnoreWhiteProperties;
import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import static com.tuoke.common.constant.JWTRedisConst.IOS_STAFF_JWT_PREFIX;
import static com.tuoke.common.constant.JWTRedisConst.JWT_PREFIX;
import static com.tuoke.common.constant.SecurityClaimConst.*;

/**
 * 网关鉴权
 *
 * @author zzg
 */
@Component
@RequiredArgsConstructor
@Slf4j
public class AuthFilter implements GlobalFilter, Ordered {

    // 排除过滤的 uri 地址，nacos自行添加
    private final IgnoreWhiteProperties ignoreWhite;

    private final RedisService redisService;

    private final String REMOTE_FEIGN_TARGET = "/remote";

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest request = exchange.getRequest();
        ServerHttpRequest.Builder mutate = request.mutate();
        String url = request.getURI().getPath();
        // 跳过不需要验证的路径
        if (StringUtils.matches(url, ignoreWhite.getWhites())) {
            return chain.filter(exchange);
        }
        // 远程调用关键词remote的也跳过
        if (StrUtil.nullToEmpty(url).endsWith(REMOTE_FEIGN_TARGET)) {
            return chain.filter(exchange);
        }
        String token = getToken(request);
        if (StringUtils.isEmpty(token)) {
            return unauthorizedResponse(exchange, "令牌不能为空");
        }
        Claims claims = JwtKit.parseToken(token);
        if (claims == null) {
            return unauthorizedResponse(exchange, "令牌已过期或验证不正确！");
        }
        // 拓客用户主键ID 或 IOS席位登录账号主键ID
        Long primaryId = JwtKit.getLong(claims, PRIMARY_ID);
        // 拓客账号的UUID
        String uuid = JwtKit.getStr(claims, UUID);
        // 拓客用户登录账号
        String userId = JwtKit.getStr(claims, USER_ID);
        // 登录的在线实例的时间戳(也是区别同一用户登录的多实例凭证)
        Long timestamp = JwtKit.getLong(claims, TIMESTAMP);
        // IOS席位登录的账号
        String staffName = JwtKit.getStr(claims, STAFF_NAME);
        // IOS席位登录的账号所属拓客用户主键ID
        Long staffUserId = JwtKit.getLong(claims, STAFF_USER_ID);
        // IOS席位登录
        if (StrUtil.isNotBlank(staffName) && ObjectUtil.isNotNull(staffUserId)) {
            if (!redisService.hasKey(IOS_STAFF_JWT_PREFIX + (staffUserId + "_" + staffName) + ":" + timestamp)) {
                return unauthorizedResponse(exchange, "登录状态已过期！");
            }
            addHeader(mutate, STAFF_NAME, staffName);
            addHeader(mutate, STAFF_USER_ID, staffUserId);
        } else {
            if (StrUtil.hasBlank(uuid, userId)) {
                return unauthorizedResponse(exchange, "令牌验证失败");
            }
            if (!redisService.hasKey(JWT_PREFIX + uuid + ":" + timestamp)) {
                return unauthorizedResponse(exchange, "登录状态已过期！");
            }
            addHeader(mutate, UUID, uuid);
            addHeader(mutate, USER_ID, userId);
        }
        addHeader(mutate, TIMESTAMP, timestamp);
        addHeader(mutate, PRIMARY_ID, primaryId);
        // 内部请求来源参数清除
        removeHeader(mutate, SecurityClaimConst.FROM_SOURCE);
        return chain.filter(exchange.mutate().request(mutate.build()).build());
    }

    private void addHeader(ServerHttpRequest.Builder mutate, String name, Object value) {
        if (value == null)
            return;
        String valueStr = value.toString();
        String valueEncode = ServletUtils.urlEncode(valueStr);
        mutate.header(name, valueEncode);
    }

    private void removeHeader(ServerHttpRequest.Builder mutate, String name) {
        mutate.headers(httpHeaders -> httpHeaders.remove(name)).build();
    }


    private Mono<Void> unauthorizedResponse(ServerWebExchange exchange, String msg) {
        log.error("[鉴权异常处理]请求路径:{}", exchange.getRequest().getPath());

        return ServletUtils.webFluxResponseWriter(exchange.getResponse(), msg, HttpConstants.Status.FORBIDDEN.getCode());
    }

    /**
     * 获取缓存key
     */
    private String getTokenKey(String token) {
        return Constants.LOGIN_TOKEN_KEY + token;
    }

    /**
     * 获取请求token
     */
    private String getToken(ServerHttpRequest request) {
        String token = request.getHeaders().getFirst(JWTConst.TOKEN_HEADER);
        // 如果前端设置了令牌前缀，则裁剪掉前缀
        if (StringUtils.isNotEmpty(token) && token.startsWith(JWTConst.TOKEN_PREFIX)) {
            token = token.replaceFirst(JWTConst.TOKEN_PREFIX, StringUtils.EMPTY);
        }
        return token;
    }

    @Override
    public int getOrder() {
        return -200;
    }
}
