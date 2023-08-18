package com.tuoke.common.constant;

public interface SecurityClaimConst {
    /**
     * 用户主键ID
     */
    String PRIMARY_ID = "primaryId";

    //
    String UUID = "uuid";

    // 用户名
    String USER_ID = "userId";

    // email
    String EMAIL = "email";

    // 登录类型 0主管 1号商
    String USER_TYPE = "userType";

    // 多实例用户登录区别时间戳
    String TIMESTAMP = "timestamp";

    /**
     * 席位账号
     */
    String STAFF_NAME = "staffName";

    /**
     * 席位所属用户ID
     */
    String STAFF_USER_ID = "staffUserId";

    /**
     * 请求来源
     */
    String FROM_SOURCE = "from-source";
}
