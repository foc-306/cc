package com.tuoke.common.utils;

import cn.hutool.core.convert.Convert;
import com.tuoke.common.constant.JWTConst;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.springframework.util.StringUtils;

/**
 * Jwt工具类
 */
public interface JwtKit {
    /**
     * parse jwt token
     */
    static Claims parseToken(String token) {
        try {
            return Jwts.parser().setSigningKey(JWTConst.SECRET).parseClaimsJws(replaceTokenPrefix(token)).getBody();
        } catch (Exception ex) {
            return null;
        }
    }

    /**
     * get value from jwt
     */
    static Object getObj(Claims claims, String key) {
        try {
            return claims.get(key);
        } catch (Exception ex) {
            return null;
        }
    }

    static Long getLong(Claims claims, String key) {
        return Convert.toLong(getObj(claims, key), null);
    }

    /**
     * get value from jwt
     */
    static String getStr(Claims claims, String key) {
        return Convert.toStr(getObj(claims, key), "");
    }

    /**
     * remove request jwt token prefix
     */
    static String replaceTokenPrefix(String token) {
        if (StringUtils.hasLength(token) && token.startsWith(JWTConst.TOKEN_PREFIX)) {
            token = token.replaceFirst(JWTConst.TOKEN_PREFIX, "");
        }
        return token;
    }
}
