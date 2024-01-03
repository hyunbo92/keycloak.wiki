```
@Configuration
@EnableWebSecurity
public class SecurityConfig extends WebSecurityConfigurerAdapter {

	@Override
	protected void configure(HttpSecurity http) throws Exception {
		http.httpBasic()  										
				.and().csrf().disable()					
				.authorizeRequests()
			    .antMatchers( "/hello")
	            .and()	  
	            .sessionManagement()	// session 기반이 아님을 선언  STATELESS
				.sessionCreationPolicy(SessionCreationPolicy.STATELESS)	
				.and()					 
	            .addFilterBefore(jwtAuthenticationFilter,CorsFilter.class); //before 필터를 통해 jwt 검증

	}

	@Bean
	public FilterRegistrationBean corsFilter() {
		UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
		CorsConfiguration config = new CorsConfiguration();
		config.setAllowCredentials(true);
		config.addAllowedOrigin("*");
		config.addAllowedHeader("*");
		config.addAllowedMethod("*");
		source.registerCorsConfiguration("/**", config);
		FilterRegistrationBean bean = new FilterRegistrationBean(new CorsFilter(source));
		bean.setOrder(0);
		return bean;
	}
}

-------------------------------------------------------------------------------------------------------

@Slf4j
@Component
public class JwtAuthenticationFilter  extends OncePerRequestFilter {//jwt 토큰에서 추출한 user_id와 db의 user_id 를 비교해 인증처리

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
		try {

			String token = parseBearerToken(request);			
			HttpServletRequest req = (HttpServletRequest) request;	  
            String path = req.getServletPath();
            log.info("Filter is running.. : " + path);
	
			List<Map<String, Object>> resultList = new ArrayList<Map<String, Object>>();
			
			// 토큰 검사하기. JWT이므로 인가 서버에 요청하지 않고도 검증 가능
			if(token != null && !token.equalsIgnoreCase(null)) {
			 // userId 가져오기. 위조된 경우 예외 처리된다.
				
				String username = tokenProvider.isValidToken(token);
				if(username==null) {
									
				}else {
					
						log.info("Authenticated user ID : " + username);						
						resultList = ApiMapper.getKeyCloackApiToken( "", username, ""); //sql 에서 id 가 있는지 확인
						if(resultList != null && resultList.size()>0) {
							//인증 완료. SecurityContextHolder에 등록해야 인증된 사용자라고 생가한다.
							AbstractAuthenticationToken authentication = new UsernamePasswordAuthenticationToken(
									username, // 인증된 사용자의 정보. 문자열이아니라 object로 유저 정보 넣어도 상관없음
									null, 
									AuthorityUtils.NO_AUTHORITIES
									);
							authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
							SecurityContext securityContext = SecurityContextHolder.createEmptyContext(); 
							securityContext.setAuthentication(authentication); 	// 인증 정보 넣기
							SecurityContextHolder.setContext(securityContext);	// 다시 등록
						}						
				}
							
			}
		} catch (Exception ex) {
			logger.error("Could not set user authentication in security context", ex);		
			 log.error("[JWTExceptionHandlerFilter] "+ex.getMessage()); 
			 response.setStatus(401);
			 response.setContentType("application/json;charset=UTF-8");
			 throw new JwtException(ex.getMessage());
		}
		filterChain.doFilter(request, response);
	}
	
	private String parseBearerToken(HttpServletRequest request) {
		// Http 요청의 헤더를 파싱해 Bearer 토큰을 리턴한다.
		String bearerToken = request.getHeader("Authorization");		
		if(StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer ")) {
			return bearerToken.substring(7); //bearer 빼고 ey~ 토큰부터 잘라서 추출
		}
		return null;
	}
}

-------------------------------------------------------------------------------------------------------

@Slf4j
@Service
public class TokenProvider {//전달받은 jwt 토큰암호화를 풀어 , db에서 확인해볼 userid 추출


	 public String isValidToken(String token) {
        try {        	
        		Claims calim =  Jwts.parserBuilder()
        			  .setSigningKey(getRSAPublicKey())    
    		          .build()
    		          .parseClaimsJws(token)
    		          .getBody();
        	      	
	        	log.info(calim.getSubject() + calim.get("preferred_username"));
	        	String user_Id=(String) calim.get("preferred_username");
	        	
	            buildJWTVerifier().verify(token.replace("Bearer ", ""));
	            log.info("Valid TOKEN");
	            return user_Id;
        } catch (CertificateException e) {
            log.info("InValid TOKEN");
            e.printStackTrace();
            throw new JwtException("유효하지 않은 토큰(CertificateException)");
        } catch(SignatureException e) {
            log.info("InValid TOKEN");
            e.printStackTrace();
            throw new JwtException("사용자 인증실패(SignatureException)");
        } catch (JWTVerificationException e) {
            log.info("InValid TOKEN");
            e.printStackTrace();
            throw new JwtException("유효하지 않은 토큰(JWTVerificationException)");          
        } catch (ExpiredJwtException e) {
            log.info("InValid TOKEN");
            e.printStackTrace();
            throw new JwtException("토큰 기한 만료");
        } catch (Exception e) {
            log.info("InValid TOKEN, Exception Occurred");
            throw new JwtException("유효하지 않은 토큰");
        }
    }
 
 
    private JWTVerifier buildJWTVerifier() throws CertificateException {
        var algo = Algorithm.RSA256(getRSAPublicKey(), null);
        return JWT.require(algo).build();
    }
 
    private RSAPublicKey getRSAPublicKey() throws CertificateException {
        var decode = Base64.getDecoder().decode(publicKey);
        var certificate = CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(decode));
        var publicKey = (RSAPublicKey) certificate.getPublicKey();
        log.info("publicKey: " + publicKey);
        return publicKey;
    }

}
-------------------------------------------------------------------------------------------------------
```
