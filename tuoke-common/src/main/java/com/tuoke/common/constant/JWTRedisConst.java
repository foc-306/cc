package com.tuoke.common.constant;

public interface JWTRedisConst {
    /**
     * redis存储jwt-token的前缀<br/>jwt-token:{uuid}:{时间戳}
     */
    String JWT_PREFIX = "jwt-token:";
    /**
     * IOS席位redis存储jwt-token的前缀<br/>ios-staff-jwt-token:{staffUserId_staffName}:{时间戳}
     */
    String IOS_STAFF_JWT_PREFIX = "ios-staff-jwt-token:";
}
