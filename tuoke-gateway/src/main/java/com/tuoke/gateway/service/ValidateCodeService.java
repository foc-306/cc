package com.tuoke.gateway.service;

import java.io.IOException;

import com.tuoke.common.domain.AjaxResult;
import com.tuoke.common.exception.CaptchaException;

/**
 * 验证码处理
 *
 * @author liuruomin
 */
public interface ValidateCodeService {
    /**
     * 生成验证码
     */
    public AjaxResult createCapcha() throws IOException, CaptchaException;

    /**
     * 校验验证码
     */
    public void checkCapcha(String key, String value) throws CaptchaException;

}
